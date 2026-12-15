#ifndef PUFFIN_TLS_H
#define PUFFIN_TLS_H

#include <inttypes.h>
#include <stdbool.h>
#include <stdlib.h>

#include <puffin/puffin.h>

#ifdef __cplusplus
extern "C"
{
#endif
    typedef enum
    {
        V1_3,
        V1_2,
        Both
    } TLS_VERSION;

    typedef enum
    {
        CLIENT,
        SERVER
    } TLS_AGENT_ROLE;

    typedef struct
    {
        const uint8_t *const bytes;
        const size_t length;
    } PEM;

    /*
     * A value of the configuration: its TLS code point (IANA registry), its IANA name and the
     * name OpenSSL-style libraries use. `name` and `alias` are NULL when tlspuffin has no name
     * for the value. The strings live as long as the program.
     */
    typedef struct
    {
        uint16_t id;
        const char *name;
        const char *alias;
    } TLS_CODEPOINT;

    /*
     * A list of values in order of preference. `is_set` false: the library's default (a harness
     * may choose its own, as it did before). A harness applies the values its library knows and
     * logs the others; a list that is set and of which the library knows no value makes the
     * creation of the agent fail (the agent would not have the configuration of its descriptor).
     */
    typedef struct
    {
        bool is_set;
        const TLS_CODEPOINT *items;
        size_t length;
    } TLS_CODEPOINT_LIST;

/*
 * The number of options of TLS_AGENT_DESCRIPTOR (the role and the fields after it, up to the
 * certificates). Adding an option adds one: every harness declares the number it handles with
 * PUFFIN_TLS_OPTIONS_HANDLED, so that a harness that was not revisited does not compile.
 */
#define PUFFIN_TLS_DESCRIPTOR_OPTIONS 8

#ifdef __cplusplus
#define PUFFIN_TLS_OPTIONS_HANDLED(n)                                                              \
    static_assert((n) == PUFFIN_TLS_DESCRIPTOR_OPTIONS,                                            \
                  "this harness does not handle every option of TLS_AGENT_DESCRIPTOR")
#else
#define PUFFIN_TLS_OPTIONS_HANDLED(n)                                                              \
    _Static_assert((n) == PUFFIN_TLS_DESCRIPTOR_OPTIONS,                                           \
                   "this harness does not handle every option of TLS_AGENT_DESCRIPTOR")
#endif

    typedef struct
    {
        uint8_t name;
        TLS_AGENT_ROLE role;
        TLS_VERSION tls_version;
        bool client_authentication;
        bool server_authentication;
        const char *cipher_string_tls13;
        const char *cipher_string_tls12;
        const char *cipher_string_tlsboth;
        const char *group_list;
        const char *sigalgs_list;

        TLS_CODEPOINT_LIST cipher_suites_tls13;
        TLS_CODEPOINT_LIST cipher_suites_tls12;
        TLS_CODEPOINT_LIST groups;
        TLS_CODEPOINT_LIST signature_schemes;

        const PEM *cert;
        const PEM *pkey;

        const PEM *const *const store;
        const size_t store_length;
    } TLS_AGENT_DESCRIPTOR;

    typedef struct TLS_PUT_INTERFACE
    {
        /*
         * Creates a new agent following the specification in the <descriptor>.
         *
         * Returns a pointer to an opaque object representing the created agent or
         * NULL if an error occurred.
         *
         * Note that the caller keeps ownership of the input <descriptor>. The
         * created agent should copy any data it needs in the future and not keep
         * any reference to the <descriptor>'s memory.
         */
        AGENT (*const create)(const TLS_AGENT_DESCRIPTOR *descriptor);

        /*
         * Reseed PUT RNG
         */
        void (*const rng_reseed)(const uint8_t *buffer, size_t length);

        /*
         * Check for capability support
         */
        bool (*const supports)(const char *capability);

        AGENT_INTERFACE agent_interface;
    } TLS_PUT_INTERFACE;

#ifdef __cplusplus
}
#endif

#endif // PUFFIN_TLS_H
