/*
 * defrag_policy.h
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

#pragma once

#include <stdint.h>

#include "storage/defrag.h"

typedef struct defrag_decision_s {
	uint32_t next;
	int64_t requested;
	const char* reason;
	uint32_t factor_pct;
} defrag_decision;

// Move one point per three points outside the band, rounding up.
static inline defrag_decision
defrag_next_lwm(const as_defrag_config* cfg, uint32_t pct, uint32_t avail,
		uint32_t queue)
{
	defrag_decision d = { .next = pct, .requested = pct };
	bool raise = avail < cfg->avail_min;

	if (! raise && avail <= cfg->avail_max) {
		d.reason = "availability in band";
		return d;
	}

	if (raise && (uint64_t)queue * 10 >= (uint64_t)cfg->queue_target * 13) {
		d.reason = "queue at or above raise threshold";
		return d;
	}

	if (raise ? pct >= cfg->lwm_max : pct <= cfg->lwm_min) {
		d.reason = raise ? "at or above LWM ceiling" : "at or below LWM floor";
		return d;
	}

	uint32_t gap = raise ? cfg->avail_min - avail : avail - cfg->avail_max;
	int64_t step = (gap + 2) / 3;

	if (step > 3) {
		step = 3;
	}

	d.reason = raise ? "availability below band" : "availability above band";
	d.requested += raise ? step : -step;
	d.next = d.requested < cfg->lwm_min ? cfg->lwm_min
			: d.requested > cfg->lwm_max ? cfg->lwm_max
										 : (uint32_t)d.requested;
	return d;
}

// The queue target has a 20% dead band. Above the band,
// distinguish a growing backlog from one already recovering free space.
static inline defrag_decision
defrag_next_sleep(const as_defrag_config* cfg, uint32_t us, uint32_t avail,
		uint32_t queue, uint32_t before, uint32_t after, uint32_t flush_size)
{
	uint64_t target = cfg->queue_target;
	defrag_decision d = { .next = us, .requested = us, .factor_pct = 100 };

	if ((uint64_t)queue * 5 < target * 4) {
		d.reason = "queue below target band";
		d.factor_pct = 110;
	}
	else if ((uint64_t)queue * 5 <= target * 6) {
		d.reason = "queue in target band";
		return d;
	}
	else if (avail > cfg->avail_max) {
		d.reason = "high queue but availability above band";
		d.factor_pct = 110;
	}
	else if (avail >= cfg->avail_min) {
		if (after < before) {
			d.reason = "high queue, availability in band, losing blocks";
			return d;
		}

		d.reason = "high queue, availability in band, no block loss";
		d.factor_pct = 110;
	}
	else {
		if (after > before) {
			d.reason = "high queue, low availability, recovering blocks";
			return d;
		}

		d.reason = "high queue, low availability, no recovery";
		d.factor_pct = after < before ? 70 : 90;
	}

	// Sleep is per flush-sized read. Scale the ceiling with the read size.
	uint32_t units = flush_size / (128 * 1024);
	uint32_t ceiling = cfg->sleep_max != 0 ? cfg->sleep_max
			: 10000 * (units == 0 ? 1 : units);

	d.requested = (int64_t)us * d.factor_pct / 100;
	d.next = d.requested > ceiling ? ceiling : (uint32_t)d.requested;

	// A runtime flush-size reduction can bring the scaled ceiling below
	// the operator's floor. In that case honor the floor.
	if (d.next < cfg->sleep_min) {
		d.next = cfg->sleep_min;
	}

	return d;
}
