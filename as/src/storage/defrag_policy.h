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

// Move one point per three points outside the band, rounding up.
static inline uint32_t
defrag_next_lwm(const as_defrag_config* cfg, uint32_t pct, uint32_t avail,
		uint32_t queue)
{
	uint64_t target = cfg->queue_target;

	if (avail < cfg->avail_min && (uint64_t)queue * 10 < target * 13 &&
			pct < cfg->lwm_max) {
		uint32_t step = (cfg->avail_min - avail + 2) / 3;

		pct += step > 3 ? 3 : step;
	}
	else if (avail > cfg->avail_max && pct > cfg->lwm_min) {
		uint32_t step = (avail - cfg->avail_max + 2) / 3;

		if (step > 3) {
			step = 3;
		}

		pct = pct > step ? pct - step : 0;
	}
	else {
		return pct;
	}

	if (pct < cfg->lwm_min) {
		return cfg->lwm_min;
	}

	return pct > cfg->lwm_max ? cfg->lwm_max : pct;
}

// The queue target has a 20% dead band. Above the band,
// distinguish a growing backlog from one already recovering free space.
static inline uint32_t
defrag_next_sleep(const as_defrag_config* cfg, uint32_t us, uint32_t avail,
		uint32_t queue, uint32_t before, uint32_t after, uint32_t flush_size)
{
	uint64_t target = cfg->queue_target;
	uint32_t factor = 11;

	if ((uint64_t)queue * 5 >= target * 4) {
		if ((uint64_t)queue * 5 <= target * 6) {
			return us;
		}

		if (avail < cfg->avail_min) {
			if (after > before) {
				return us;
			}

			factor = after < before ? 7 : 9;
		}
		else if (avail <= cfg->avail_max && after < before) {
			return us;
		}
	}

	// Sleep is per flush-sized read. Scale the ceiling with the read size.
	uint32_t units = flush_size / (128 * 1024);
	uint32_t ceiling = cfg->sleep_max != 0 ? cfg->sleep_max
			: 10000 * (units == 0 ? 1 : units);
	uint64_t next = (uint64_t)us * factor / 10;

	if (next > ceiling) {
		next = ceiling;
	}

	// A runtime flush-size reduction can bring the scaled ceiling below
	// the operator's floor. In that case honor the floor.
	return next < cfg->sleep_min ? cfg->sleep_min : (uint32_t)next;
}
