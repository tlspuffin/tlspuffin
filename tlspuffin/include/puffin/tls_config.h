#ifndef PUFFIN_TLS_CONFIG_H
#define PUFFIN_TLS_CONFIG_H

/*
 * Helpers of the harnesses to apply the lists of values of an agent's configuration
 * (TLS_CODEPOINT_LIST of tls.h) with the APIs of their libraries that take names.
 */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <puffin/puffin.h>
#include <puffin/tls.h>

#ifdef __cplusplus
extern "C"
{
#endif

/* The longest list of names a harness builds. */
#define PUFFIN_NAMES_MAX 8192

    /*
     * The name of <value>: its alias if <use_alias> and it has one, its IANA name otherwise, NULL
     * if tlspuffin has none.
     */
    static inline const char *puffin_codepoint_name(const TLS_CODEPOINT *value, bool use_alias)
    {
        if (use_alias && value->alias != NULL)
        {
            return value->alias;
        }
        return value->name;
    }

    /*
     * Writes the names of <list> into <out>, separated by <separator>. The values without a name
     * are left out and logged. Returns false when <out> is too small.
     */
    static inline bool puffin_join_names(const TLS_CODEPOINT_LIST *list,
                                         bool use_alias,
                                         char separator,
                                         char *out,
                                         size_t out_len)
    {
        size_t offset = 0;
        if (out_len == 0)
        {
            return false;
        }
        out[0] = '\0';
        for (size_t i = 0; i < list->length; ++i)
        {
            const char *name = puffin_codepoint_name(&list->items[i], use_alias);
            if (name == NULL)
            {
                _log(PUFFIN.debug, "no name for the value 0x%04x: left out", list->items[i].id);
                continue;
            }
            size_t len = strlen(name);
            if (offset + len + 2 > out_len)
            {
                return false;
            }
            if (offset > 0)
            {
                out[offset++] = separator;
            }
            memcpy(out + offset, name, len);
            offset += len;
            out[offset] = '\0';
        }
        return true;
    }

    /* A setter of a library: true when the library takes the list of names <names>. */
    typedef bool (*puffin_names_setter)(void *ctx, const char *names);

    /*
     * Applies <list> with <set>: the whole list, or, when the library refuses it, the values it
     * takes alone, in order, the others being logged. Returns false when the library takes none,
     * or when the list has no value: the agent would not have the configuration of its
     * descriptor (see TLS_CODEPOINT_LIST). <what> names the list in the logs.
     */
    static inline bool puffin_apply_names(void *ctx,
                                          const TLS_CODEPOINT_LIST *list,
                                          bool use_alias,
                                          char separator,
                                          puffin_names_setter set,
                                          const char *what)
    {
        // on the stack: agents may be created by several threads at once
        char names[PUFFIN_NAMES_MAX];
        char taken[PUFFIN_NAMES_MAX];

        if (!puffin_join_names(list, use_alias, separator, names, sizeof(names)))
        {
            _log(PUFFIN.error, "%s: the list of names is too long", what);
            return false;
        }
        if (names[0] != '\0' && set(ctx, names))
        {
            _log(PUFFIN.debug, "%s: %s", what, names);
            return true;
        }

        // the library refuses the list: keep the values it takes alone
        size_t offset = 0;
        taken[0] = '\0';
        for (size_t i = 0; i < list->length; ++i)
        {
            const char *name = puffin_codepoint_name(&list->items[i], use_alias);
            if (name == NULL || !set(ctx, name))
            {
                _log(PUFFIN.debug,
                     "%s: the library does not know 0x%04x (%s), left out",
                     what,
                     list->items[i].id,
                     name == NULL ? "no name" : name);
                continue;
            }
            size_t len = strlen(name);
            if (offset + len + 2 > sizeof(taken))
            {
                break;
            }
            if (offset > 0)
            {
                taken[offset++] = separator;
            }
            memcpy(taken + offset, name, len);
            offset += len;
            taken[offset] = '\0';
        }
        if (offset == 0 || !set(ctx, taken))
        {
            _log(PUFFIN.error, "%s: the library knows none of the values of the list", what);
            return false;
        }
        _log(PUFFIN.debug, "%s: %s", what, taken);
        return true;
    }

#ifdef __cplusplus
}
#endif

#endif // PUFFIN_TLS_CONFIG_H
