/*
 * Copyright (c) 2026 Parkeze, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief The tables `west pkz manifest` generates from a package's device.json
 *        and commands.json.
 *
 * Only what the device needs to run: the fields it reports with their
 * deadbands and heartbeats, each command's params check and remote flag, the
 * settings check, and the package hash the device reports as state.package.
 * What the data means and how it is shown is the package's, on the network;
 * none of it is compiled in. The application links exactly one generated
 * table set, which defines @ref pkz_manifest.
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

/** Who is asking, in increasing power: a command's `by.role`, an assertion's role. */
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

struct pkz_schema;

/**
 * The check for one value: the part of JSON Schema the generator models
 * (type, a string enum, minimum, maximum, maxLength, default, required, nested
 * objects' properties, and arrays' items, minItems and maxItems). Keywords it
 * does not model are left to the network, which checks params against the
 * whole schema before it sends a command.
 */
struct pkz_schema_prop {
	/** The member's name; NULL for an array's items. */
	const char *name;
	/** PKZ_T_NONE takes any value. */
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
	/** For arrays: how many items, max_items 0 for no limit. */
	uint16_t min_items;
	uint16_t max_items;
	/** For arrays: each item's check, or NULL for any. */
	const struct pkz_schema_prop *items;
	/** For objects: their members' check, or NULL for any. */
	const struct pkz_schema *object;
	/** The default for a number, integer or boolean (non-zero is true). */
	double dflt;
	/** The default for a string. */
	const char *dflt_str;
};

/** An object schema: command params, the settings, or a nested object. */
struct pkz_schema {
	const struct pkz_schema_prop *props;
	size_t n_props;
	/** Whether members not in props are accepted. */
	bool additional;
};

/** One command from commands.json. */
struct pkz_command_def {
	const char *name;
	/** false: only the device itself may do it, the SDK refuses it remotely. */
	bool remote;
	const struct pkz_schema *params;
};

/** What the device runs by, from its package. */
struct pkz_manifest {
	const struct pkz_field *fields;
	size_t n_fields;
	const struct pkz_command_def *commands;
	size_t n_commands;
	const struct pkz_schema *settings;
	/** "sha256:<hex>" over device.json, a zero byte, then commands.json: state.package. */
	const char *package;
};

/** Defined by the application's generated manifest. */
extern const struct pkz_manifest pkz_manifest;

/** Look up a field's index; negative if the manifest has no such field. */
int pkz_manifest_field(const struct pkz_manifest *m, const char *id);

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
