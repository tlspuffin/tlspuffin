#ifndef PUFFIN_TLS_CONFIG_H
#define PUFFIN_TLS_CONFIG_H

/*
 * Helpers of the harnesses to apply the lists of values of an agent's configuration
 * (TLS_CODEPOINT_LIST of tls.h) with the APIs of their libraries that take names.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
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

/* The longest identity and key of an external PSK a harness keeps. */
#define PUFFIN_PSK_IDENTITY_MAX 128
#define PUFFIN_PSK_KEY_MAX 64

    /*
     * An external PSK of the agent (TLS_PSK of tls.h), copied: the PSK callbacks of the libraries
     * read it after the descriptor is gone.
     */
    typedef struct
    {
        uint16_t id;
        uint8_t identity[PUFFIN_PSK_IDENTITY_MAX];
        size_t identity_len;
        uint8_t key[PUFFIN_PSK_KEY_MAX];
        size_t key_len;
        uint8_t hash;
        bool imported;
    } PUFFIN_PSK;

    /*
     * The external PSKs of an agent and, for the claim of the end of a handshake
     * (CLAIM_FIELD_PSK_IDENTITY), the identity of the one its library chose, as its callbacks saw
     * it.
     */
    typedef struct
    {
        PUFFIN_PSK *items;
        size_t length;
        bool chosen_set;
        uint8_t chosen[PUFFIN_PSK_IDENTITY_MAX];
        size_t chosen_len;
    } PUFFIN_PSKS;

    /*
     * Copies the PSKs of <list> into <psks>, which owns them (puffin_psks_free). A PSK whose
     * identity or key is too long is left out and logged. Returns false if it cannot allocate.
     */
    static inline bool puffin_psks_copy(PUFFIN_PSKS *psks, const TLS_PSK_LIST *list)
    {
        memset(psks, 0, sizeof(*psks));
        if (list->length == 0)
        {
            return true;
        }
        psks->items = (PUFFIN_PSK *)calloc(list->length, sizeof(PUFFIN_PSK));
        if (psks->items == NULL)
        {
            return false;
        }
        for (size_t i = 0; i < list->length; i++)
        {
            const TLS_PSK *psk = &list->items[i];
            if (psk->identity_len == 0 || psk->identity_len > PUFFIN_PSK_IDENTITY_MAX ||
                psk->key_len > PUFFIN_PSK_KEY_MAX)
            {
                _log(PUFFIN.error, "external PSK %u: identity or key too long, left out", psk->id);
                continue;
            }
            PUFFIN_PSK *copy = &psks->items[psks->length++];
            copy->id = psk->id;
            memcpy(copy->identity, psk->identity, psk->identity_len);
            copy->identity_len = psk->identity_len;
            memcpy(copy->key, psk->key, psk->key_len);
            copy->key_len = psk->key_len;
            copy->hash = psk->hash;
            copy->imported = psk->imported;
        }
        return true;
    }

    static inline void puffin_psks_free(PUFFIN_PSKS *psks)
    {
        free(psks->items);
        memset(psks, 0, sizeof(*psks));
    }

    /* The PSK of <psks> whose identity is <identity>, NULL if none. */
    static inline const PUFFIN_PSK *
    puffin_psks_find(const PUFFIN_PSKS *psks, const uint8_t *identity, size_t identity_len)
    {
        for (size_t i = 0; i < psks->length; i++)
        {
            if (psks->items[i].identity_len == identity_len &&
                memcmp(psks->items[i].identity, identity, identity_len) == 0)
            {
                return &psks->items[i];
            }
        }
        return NULL;
    }

    /* Records <identity> as the identity of the PSK the library chose; NULL: none. */
    static inline void
    puffin_psks_choose(PUFFIN_PSKS *psks, const uint8_t *identity, size_t identity_len)
    {
        psks->chosen_set = identity != NULL && identity_len <= PUFFIN_PSK_IDENTITY_MAX;
        psks->chosen_len = psks->chosen_set ? identity_len : 0;
        if (psks->chosen_set)
        {
            memcpy(psks->chosen, identity, identity_len);
        }
    }

#ifdef __cplusplus
}
#endif

#endif // PUFFIN_TLS_CONFIG_H
