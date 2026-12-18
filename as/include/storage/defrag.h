/*
 * defrag.h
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

#include <stdbool.h>
#include <stdint.h>

typedef struct as_defrag_config_s {
	uint32_t interval;
	bool sweep;
	uint32_t avail_max;
	uint32_t avail_min;
	uint32_t lwm_max;
	uint32_t lwm_min;
	uint32_t queue_target;
	uint32_t sleep_max;
	uint32_t sleep_min;
} as_defrag_config;

struct as_namespace_s;

const char* as_defrag_validate(const as_defrag_config* cfg);
as_defrag_config as_defrag_get_config(const struct as_namespace_s* ns);
bool as_defrag_set_config(struct as_namespace_s* ns,
		const as_defrag_config* cfg, const char* key, const char* value);
void as_defrag_start(void);
void as_defrag_stop(void);
void as_defrag_enable(struct as_namespace_s* ns, bool enabled);
void as_defrag_set_lwm(struct as_namespace_s* ns, uint32_t pct);
void as_defrag_set_sleep(struct as_namespace_s* ns, uint32_t us);
