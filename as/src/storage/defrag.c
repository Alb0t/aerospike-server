/*
 * defrag.c
 *
 * Copyright (C) 2026 Aerospike, Inc.
 *
 * Portions may be licensed to Aerospike, Inc. under one or more contributor
 * license agreements.
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see http://www.gnu.org/licenses/
 */

#include "storage/defrag.h"

#include <unistd.h>

#include "aerospike/as_atomic.h"
#include "citrusleaf/cf_clock.h"

#include "cf_mutex.h"
#include "cf_thread.h"
#include "log.h"

#include "base/cfg.h"
#include "base/datamodel.h"
#include "storage/storage.h"

#include "defrag_policy.h"

// Info serializes manual changes and enable requests. This lock additionally
// makes disable wait for any in-flight sample and prevents storage access
// after shutdown. Never hold it over the observation interval.
static cf_mutex g_lock = CF_MUTEX_INIT;
static bool g_running;
static bool g_stopping;

static void* run_defrag_autotune(void* udata);
static void adjust(as_namespace* ns, bool second);

const char*
as_defrag_validate(const as_defrag_config* cfg)
{
	if (cfg->interval < 10 || cfg->interval > 86400) {
		return "defrag-autotune-interval must be 10 to 86400 seconds";
	}

	if (cfg->avail_min >= cfg->avail_max || cfg->avail_max > 100) {
		return "require defrag-avail-min-pct < defrag-avail-max-pct <= 100";
	}

	if (cfg->lwm_min < 1 || cfg->lwm_min > cfg->lwm_max || cfg->lwm_max > 99) {
		return "require 1 <= defrag-lwm-min-pct <= defrag-lwm-max-pct <= 99";
	}

	if (cfg->queue_target == 0) {
		return "defrag-queue-target must be positive";
	}

	if (cfg->sleep_max != 0 && cfg->sleep_min > cfg->sleep_max) {
		return "defrag-sleep-min exceeds defrag-sleep-max";
	}

	return NULL;
}

as_defrag_config
as_defrag_get_config(const as_namespace* ns)
{
	cf_mutex_lock(&g_lock);
	as_defrag_config cfg = ns->defrag_config;
	cf_mutex_unlock(&g_lock);
	return cfg;
}

bool
as_defrag_set_config(as_namespace* ns, const as_defrag_config* cfg,
		const char* key, const char* value)
{
	if (ns->storage_type != AS_STORAGE_ENGINE_SSD) {
		return false;
	}

	const char* error = as_defrag_validate(cfg);

	if (error != NULL) {
		cf_warning(AS_INFO, "{%s} %s", ns->name, error);
		return false;
	}

	cf_mutex_lock(&g_lock);
	ns->defrag_config = *cfg;
	cf_mutex_unlock(&g_lock);
	cf_info(AS_INFO, "{%s} set %s to %s", ns->name, key, value);
	return true;
}

void
as_defrag_start(void)
{
	for (uint32_t i = 0; i < g_config.n_namespaces; i++) {
		as_namespace* ns = g_config.namespaces[i];

		if (ns->storage_defrag_autotune) {
			as_defrag_enable(ns, true);
			return;
		}
	}
}

void
as_defrag_stop(void)
{
	cf_mutex_lock(&g_lock);
	g_stopping = true;
	cf_mutex_unlock(&g_lock);
}

void
as_defrag_enable(as_namespace* ns, bool enabled)
{
	cf_mutex_lock(&g_lock);

	if (! enabled) {
		ns->defrag_next_ms = 0;
		ns->defrag_sample_pending = false;
	}

	as_store_bool(&ns->storage_defrag_autotune, enabled);
	cf_info(AS_DRV_SSD, "{%s} defrag-autotune %s", ns->name,
			enabled ? "enabled" : "disabled");

	if (enabled && ! g_running && ! g_stopping) {
		g_running = true;
		cf_thread_create_detached(run_defrag_autotune, NULL);
	}

	cf_mutex_unlock(&g_lock);
}

void
as_defrag_set_lwm(as_namespace* ns, uint32_t pct)
{
	uint32_t old = ns->storage_defrag_lwm_pct;

	cf_info(AS_INFO, "{%s} defrag-lwm-pct %u -> %u", ns->name, old, pct);
	as_store_uint32(&ns->storage_defrag_lwm_pct, pct);
	as_store_uint32(&ns->defrag_lwm_size, (WBLOCK_SZ * pct) / 100);

	if (pct > old &&
			(! ns->storage_defrag_autotune || ns->defrag_config.sweep)) {
		as_storage_defrag_sweep(ns);
	}
}

void
as_defrag_set_sleep(as_namespace* ns, uint32_t us)
{
	cf_info(AS_INFO, "{%s} defrag-sleep %u -> %u", ns->name,
			ns->storage_defrag_sleep, us);
	as_store_uint32(&ns->storage_defrag_sleep, us);
}

static void*
run_defrag_autotune(void* udata)
{
	while (true) {
		cf_mutex_lock(&g_lock);

		bool active = false;
		uint64_t now = cf_getms();

		for (uint32_t i = 0; ! g_stopping && i < g_config.n_namespaces; i++) {
			as_namespace* ns = g_config.namespaces[i];

			if (ns->storage_defrag_autotune) {
				active = true;

				if (now >= ns->defrag_next_ms) {
					adjust(ns, ns->defrag_sample_pending);
				}
			}
		}

		if (! active) {
			g_running = false;
			cf_mutex_unlock(&g_lock);
			return NULL;
		}

		cf_mutex_unlock(&g_lock);
		sleep(1);
	}
}

static void
adjust(as_namespace* ns, bool second)
{
	uint32_t avail;
	as_storage_stats(ns, &avail, NULL);

	uint32_t n = as_namespace_device_count(ns);
	uint32_t queue = 0;
	uint32_t free_min = UINT32_MAX;

	for (uint32_t i = 0; i < n; i++) {
		storage_device_stats stats;
		as_storage_device_stats(ns, i, &stats);

		if (stats.defrag_q_sz > queue) {
			queue = stats.defrag_q_sz;
		}

		if (stats.n_free_wblocks < free_min) {
			free_min = stats.n_free_wblocks;
		}
	}

	const as_defrag_config* cfg = &ns->defrag_config;

	ns->defrag_sample_pending = ! second;
	ns->defrag_next_ms = cf_getms() + (second ? cfg->interval - 5 : 5) * 1000;

	if (! second) {
		ns->defrag_free_before = free_min;

		uint32_t pct = ns->storage_defrag_lwm_pct;
		defrag_decision d = defrag_next_lwm(cfg, pct, avail, queue);

		cf_debug(AS_DRV_SSD,
				"{%s} defrag-autotune %s LWM %u->%u step=%+ld bounds=%u-%u "
				"avail=%u target=%u-%u queue_max=%u raise_below=%lu "
				"sweep=%s reason=%s",
				ns->name,
				d.next == pct ? "hold" : d.next > pct ? "raise" : "lower",
				pct, d.next, d.requested - pct, cfg->lwm_min, cfg->lwm_max,
				avail, cfg->avail_min, cfg->avail_max, queue,
				((uint64_t)cfg->queue_target * 13 + 9) / 10,
				d.next > pct && cfg->sweep ? "yes" : "no", d.reason);

		if (d.next != pct) {
			as_defrag_set_lwm(ns, d.next);
		}

		return;
	}

	uint32_t us = ns->storage_defrag_sleep;
	uint32_t before = ns->defrag_free_before;
	int64_t delta = (int64_t)free_min - before;
	defrag_decision d = defrag_next_sleep(cfg, us, avail, queue, before,
			free_min, as_load_uint32(&ns->storage_flush_size));

	cf_debug(AS_DRV_SSD,
			"{%s} defrag-autotune %s sleep_us=%u->%u factor=%u%% "
			"requested_us=%ld limited_by=%s queue_max=%u target=%u +/-20%% "
			"avail=%u target_avail=%u-%u min_free_wblocks=%u->%u "
			"delta=%+ld trend=%s reason=%s",
			ns->name,
			d.next == us ? "hold" : d.next < us ? "speed up" : "slow down",
			us, d.next, d.factor_pct, d.requested,
			d.next == d.requested ? "none"
					: d.next > d.requested ? "floor" : "ceiling",
			queue, cfg->queue_target, avail, cfg->avail_min, cfg->avail_max,
			before, free_min, delta,
			delta == 0 ? "flat" : delta > 0 ? "improving" : "falling", d.reason);

	if (d.next != us) {
		as_defrag_set_sleep(ns, d.next);
	}
}
