/*
 * The Go plugin bundle, for an application that links it itself rather than
 * through leaf-ffi's plugin-go-bundle feature.
 *
 * The bundle carries several Go plugins in one library, which shares one Go
 * runtime. Register each with leaf as a builtin before leaf_run_*:
 *
 *     for (size_t i = 0; i < leafabi_bundle_count(); i++) {
 *         const char* name;
 *         leafgo_descriptor_fn get_descriptor;
 *         if (leafabi_bundle_entry(i, &name, &get_descriptor) == 0) {
 *             leaf_register_plugin(name, get_descriptor);
 *         }
 *     }
 *
 * Both functions wait, briefly and once, for the Go runtime to come up, and
 * neither enters Go, so any thread may call them.
 */

#ifndef LEAFGO_BUNDLE_H
#define LEAFGO_BUNDLE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A plugin's descriptor function, as leaf_register_plugin takes it. */
typedef const void* (*leafgo_descriptor_fn)(void);

/* How many plugins the bundle carries. */
size_t leafabi_bundle_count(void);

/* The name plugin `index` registers under -- what a configuration's builtin=
 * refers to -- and its descriptor function. Returns 0, or -1 for an index past
 * the end or a NULL out pointer. The name lives as long as the process. */
int leafabi_bundle_entry(size_t index, const char** name, leafgo_descriptor_fn* get_descriptor);

#ifdef __cplusplus
}
#endif

#endif /* LEAFGO_BUNDLE_H */
