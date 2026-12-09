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

    /*
     * The kind of identity that the certificate of the peer has to carry (RFC 6125, RFC 9525).
     */
    typedef enum
    {
        PEER_IDENTITY_NONE,
        PEER_IDENTITY_DNS,
        PEER_IDENTITY_IP,
        PEER_IDENTITY_EMAIL
    } TLS_PEER_IDENTITY_TYPE;

    typedef struct
    {
        const uint8_t *const bytes;
        const size_t length;
    } PEM;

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

        const PEM *cert;
        const PEM *pkey;

        /*
         * The certificates that the agent trusts to verify the certificate of the peer.
         */
        const PEM *const *const store;
        const size_t store_length;

        /*
         * The identity that the certificate of the peer has to carry: when
         * <peer_identity_type> is not PEER_IDENTITY_NONE, <peer_identity> is a NUL-terminated
         * DNS name, IP address (textual form) or e-mail address, and the agent has to refuse a
         * peer certificate that does not carry it. The harness has to copy it.
         */
        TLS_PEER_IDENTITY_TYPE peer_identity_type;
        const char *peer_identity;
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
