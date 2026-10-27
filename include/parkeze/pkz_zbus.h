/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Forward an application's zbus messages as events.
 */

#ifndef PARKEZE_PKZ_ZBUS_H_
#define PARKEZE_PKZ_ZBUS_H_

#include <zephyr/zbus/zbus.h>
#include <parkeze/pkz.h>

#ifdef __cplusplus
extern "C" {
#endif

/** An event to raise, filled by the application's map function. */
struct pkz_zbus_event {
	const char *name;
	enum pkz_sev sev;
	struct pkz_kv data[CONFIG_PKZ_EVENT_DATA_MAX];
	size_t n;
};

/**
 * Turn a channel's message into an event. Return true to raise it, false to
 * let the message pass. Runs in the publisher's context, like any listener.
 */
typedef bool (*pkz_zbus_map_t)(const struct zbus_channel *chan, const void *msg,
			       struct pkz_zbus_event *ev);

/** @cond INTERNAL_HIDDEN */
void pkz_zbus_forward(const struct zbus_channel *chan, pkz_zbus_map_t map);
/** @endcond */

/**
 * Define a zbus listener that raises an event for each message @p _map
 * accepts. Add it to a channel with ZBUS_CHAN_ADD_OBS(chan, _name, prio) or
 * in the channel's ZBUS_OBSERVERS().
 */
#define PKZ_ZBUS_EVENT_LISTENER(_name, _map)                                                 \
	static void _CONCAT(_name, _cb)(const struct zbus_channel *chan)                     \
	{                                                                                    \
		pkz_zbus_forward(chan, _map);                                                \
	}                                                                                    \
	ZBUS_LISTENER_DEFINE(_name, _CONCAT(_name, _cb))

#ifdef __cplusplus
}
#endif

#endif /* PARKEZE_PKZ_ZBUS_H_ */
