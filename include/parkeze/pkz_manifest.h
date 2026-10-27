/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief The tables `west pkz manifest` generates from a package's device.json
 *        and commands.json.
 *
 * The application links exactly one generated manifest, which defines
 * @ref pkz_manifest. The SDK reads field, event, command and settings rules
 * from it and publishes its encoded bytes as the retained manifest.
 */

#ifndef PARKEZE_PKZ_MANIFEST_H_
#define PARKEZE_PKZ_MANIFEST_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A reading's type in device.json. */
enum pkz_field_type {
	PKZ_FIELD_NUMBER,
	PKZ_FIELD_INT,
	PKZ_FIELD_BOOL,
};

/** One reading from device.json's fields. */
struct pkz_field {
	const char *id;
	enum pkz_field_type type;
	/** Smallest change that is reported; 0 reports any change. */
	double deadband;
	/** Seconds after which the value is reported unchanged; 0 never. */
	uint32_t heartbeat;
};

/** An event's severity. */
enum pkz_sev {
	PKZ_SEV_INFO,
	PKZ_SEV_WARNING,
	PKZ_SEV_CRITICAL,
};

/** One event from device.json's events. */
struct pkz_event_def {
	const char *name;
	enum pkz_sev sev;
};

/** Who sent a command, in increasing power. */
enum pkz_role {
	PKZ_ROLE_NONE,
	PKZ_ROLE_VIEWER,
	PKZ_ROLE_OPERATOR,
	PKZ_ROLE_OWNER,
	PKZ_ROLE_ADMIN,
};

/** A value's type in a schema or a decoded document. */
enum pkz_type {
	PKZ_T_NONE,
	PKZ_T_NULL,
	PKZ_T_BOOL,
	PKZ_T_INT,
	PKZ_T_NUMBER,
	PKZ_T_STRING,
	PKZ_T_OBJECT,
	PKZ_T_ARRAY,
};

/**
 * One property of an object schema: the part of JSON Schema the generator
 * accepts (type, enum of strings, minimum, maximum, maxLength, default,
 * required). It refuses a schema that needs more, so nothing is silently
 * unchecked.
 */
struct pkz_schema_prop {
	const char *name;
	enum pkz_type type;
	bool required;
	bool has_min;
	bool has_max;
	bool has_default;
	double min;
	double max;
	/** For strings: the allowed values, or NULL for any. */
	const char *const *enums;
	uint8_t n_enums;
	/** For strings: the longest allowed, 0 for no limit. */
	uint16_t max_len;
	/** The default for a number, integer or boolean (non-zero is true). */
	double dflt;
	/** The default for a string. */
	const char *dflt_str;
};

/** An object schema: command params, or the settings. */
struct pkz_schema {
	const struct pkz_schema_prop *props;
	size_t n_props;
	/** Whether members not in props are accepted. */
	bool additional;
};

/** One command from commands.json. */
struct pkz_command_def {
	const char *name;
	enum pkz_role role;
	/** false: only the device itself may do it, the SDK refuses it remotely. */
	bool remote;
	uint16_t expiry_s;
	const struct pkz_schema *params;
};

/** A package's manifest. */
struct pkz_manifest {
	const struct pkz_field *fields;
	size_t n_fields;
	const struct pkz_event_def *events;
	size_t n_events;
	const struct pkz_command_def *commands;
	size_t n_commands;
	const struct pkz_schema *settings;
	/** `{ "device": ..., "commands": [...] }` as the CBOR the device publishes. */
	const uint8_t *doc;
	size_t doc_len;
	/** "sha256:<hex>" over doc, which state.manifest names. */
	const char *hash;
	/** device.json's ui.port, 0 without a web UI. */
	uint16_t ui_port;
};

/** Defined by the application's generated manifest. */
extern const struct pkz_manifest pkz_manifest;

/** Look up a field's index; negative if the manifest has no such field. */
int pkz_manifest_field(const struct pkz_manifest *m, const char *id);

/** Look up an event; NULL if the manifest has no such event. */
const struct pkz_event_def *pkz_manifest_event(const struct pkz_manifest *m, const char *name);

/** Look up a command; NULL if the manifest has no such command. */
const struct pkz_command_def *pkz_manifest_command(const struct pkz_manifest *m,
						   const char *name);

/** Look up a schema property; NULL if the schema has none by that name. */
const struct pkz_schema_prop *pkz_schema_prop(const struct pkz_schema *s, const char *name,
					      size_t name_len);

#ifdef __cplusplus
}
#endif

#endif /* PARKEZE_PKZ_MANIFEST_H_ */
