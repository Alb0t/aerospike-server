#include <assert.h>

#include "../../as/src/storage/defrag_policy.h"

int
main(void)
{
	as_defrag_config cfg = { .avail_min = 28, .avail_max = 31,
		.lwm_min = 10, .lwm_max = 55, .queue_target = 1000, .sleep_min = 2000 };

	assert(defrag_next_lwm(&cfg, 40, 28, 0).next == 40);
	assert(defrag_next_lwm(&cfg, 40, 31, 0).next == 40);
	assert(defrag_next_lwm(&cfg, 40, 25, 1299).next == 41);
	assert(defrag_next_lwm(&cfg, 40, 24, 0).next == 42);
	assert(defrag_next_lwm(&cfg, 40, 0, 0).next == 43);
	assert(defrag_next_lwm(&cfg, 40, 0, 1300).next == 40);
	assert(defrag_next_lwm(&cfg, 54, 0, 0).next == 55);
	assert(defrag_next_lwm(&cfg, 11, 99, 2000).next == 10);
	assert(defrag_next_lwm(&cfg, 40, 35, 2000).next == 38);

	const uint32_t flush = 128 * 1024;

	assert(defrag_next_sleep(&cfg, 5000, 10, 799, 2, 1, flush).next == 5500);
	assert(defrag_next_sleep(&cfg, 5000, 10, 800, 2, 1, flush).next == 5000);
	assert(defrag_next_sleep(&cfg, 5000, 10, 1200, 2, 1, flush).next == 5000);
	assert(defrag_next_sleep(&cfg, 5000, 10, 1201, 2, 1, flush).next == 3500);
	assert(defrag_next_sleep(&cfg, 5000, 10, 1201, 2, 2, flush).next == 4500);
	assert(defrag_next_sleep(&cfg, 5000, 10, 1201, 2, 3, flush).next == 5000);
	assert(defrag_next_sleep(&cfg, 5000, 28, 1201, 2, 1, flush).next == 5000);
	assert(defrag_next_sleep(&cfg, 5000, 31, 1201, 2, 2, flush).next == 5500);
	assert(defrag_next_sleep(&cfg, 5000, 32, 1201, 2, 1, flush).next == 5500);
	assert(defrag_next_sleep(&cfg, 1000, 10, 1201, 2, 1, flush).next == 2000);
	assert(defrag_next_sleep(&cfg, 9999, 50, 0, 0, 0, flush / 2).next == 10000);
	assert(defrag_next_sleep(&cfg, UINT32_MAX, 50, 0, 0, 0, 8 * flush).next ==
			80000);

	defrag_decision hold = defrag_next_sleep(&cfg, 1000, 10, 1201, 2, 3, flush);
	assert(hold.next == 1000 && hold.factor_pct == 100);
	defrag_decision limited =
			defrag_next_sleep(&cfg, 2000, 10, 1201, 2, 1, flush);
	assert(limited.requested == 1400 && limited.next == 2000);
	cfg.lwm_min = 1;
	assert(defrag_next_lwm(&cfg, 2, 100, 0).next == 1);
	cfg.queue_target = 101;
	cfg.avail_min = 35;
	cfg.avail_max = 38;
	cfg.lwm_max = 41;
	cfg.sleep_max = 5100;
	assert(defrag_next_lwm(&cfg, 40, 30, 131).next == 41);
	assert(defrag_next_lwm(&cfg, 40, 30, 132).next == 40);
	assert(defrag_next_sleep(&cfg, 5000, 30, 121, 2, 1, flush).next == 5000);
	assert(defrag_next_sleep(&cfg, 5000, 30, 122, 2, 1, flush).next == 3500);
	assert(defrag_next_sleep(&cfg, 5000, 30, 80, 2, 1, flush).next == 5100);
	return 0;
}
