/*
 * sshpuffin/harness/openssh/include/keys.h
 *
 * The keys of the OpenSSH server harness: hostHonest, the server PUTs' host key (the libssh harness
 * embeds the same one), and the public keys that sshd authorizes, which are those of
 * <puffin/ssh_authorized_creds.h>: keyHonest for userHonest and the attacker's own key for
 * userAttackerAuthorized (their SHA-256 fingerprints are the table's). The private halves of the
 * user keys are in the Rust mapper (sshpuffin/src/ssh/fn_crypto.rs).
 */
#ifndef PUFFIN_HARNESS_SSH_OPENSSH_KEYS_H
#define PUFFIN_HARNESS_SSH_OPENSSH_KEYS_H

static const char HOST_HONEST_KEY[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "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\n"
    "-----END OPENSSH PRIVATE KEY-----\n";

/* An authorized_keys line per authorized user: AuthorizedKeysFile is <dir>/authorized_keys.%u */
static const struct
{
    const char *user;
    const char *line;
} AUTHORIZED_KEYS[] = {
    {"userHonest",
     "ssh-rsa "
     "AAAAB3NzaC1yc2EAAAADAQABAAABgQDIo3dU5qc/"
     "pmXXpw8seByiveqMsAcNiTSuDFunzap9vjvWKJ79qiAhp8YsQSBBn1d1r3xsG2EDMoZpIQKH6v6w2t5XCXEN4wngOsPK+"
     "2nqZiE5p1mKz9AhdYgypE9a57ItvHAsDmkTZOk2Rd+hQOr7x6yCu7ZFsf8Ow8BlxMSkYCwC3eidp5khxwsS3TmttG+"
     "VcU0lNC7I8wdGmdvb2MhdocqKeHwr2M34yfH2A6o9o3oS/TYl1jYHdfBZLmm8qF/"
     "JycLf93RiuCE5YuL7HLzbDiT1kOhXz5XgkUb7JoHgo10xhsNpgnWjPIF8EfZV1jYpBwFvgXkBHRvYn8WaDypldLYGQDNt"
     "sjZm95Gs2j5gnAOLVklaLypk1+THbmKOVS//rLPuK1Zpd4E57pwZ8H8+c44SmM1uJMPhxYVm4FmHj5qVhdH2Z3kY/"
     "g2u6CiHdEZLL6F7GMBpJk8Gbm5oAY2FAfuMPJKSq3JWSSag9h9FWjqNMYOieRW1PoQefQ6a1Hs= keyHonest\n"},
    {"userAttackerAuthorized",
     "ssh-rsa "
     "AAAAB3NzaC1yc2EAAAADAQABAAABgQCRk6C4B9TlSw8McUr7Kq3a/HqG3QiGpYwNs4bwpjED1qjQA/"
     "FhAgJIHziQX0LP1NTtT7yPtIItf3rl2Ua+v06UXUcocdgeqYB+"
     "P8qI1MHpBPcnmj1Wud2M6GCZVnXGPf75iu7hUAYpnVe9aUADBTnzVXoCdNpXnK9pmvVKa3b+"
     "hUoSNEll2RauWj3F85JqhyF35wZolqJpR9OOYHeC5UjHkhS/"
     "k9VKynpt9eV7W2Ztv7+"
     "benY6fIGEbYE9Tb7tr77NNq9197mMqPNwq2SHDZoNhYtVKRqgOnZ1aqPvV0kD0zhxar8D2uuggvznJxq8PwM1RikPRBi2"
     "g8al/WV/jW/Ypru/xJaAKkN+lAcb0a53gOc+btPXVN49weHyEZ//Uc0IWgE81aujcjPIP6xhzol6R8CLBvXjH/P7E/"
     "YDl9qfhFfSoKqvqwWBTI57Wgnz8HoIzgi6xhXVtFFYb2WgRd93tdB3Bz9CorfLexx7GYaCm+"
     "rfHJLrIUk0jrpD8n8HtBU= keyAttackerAuthorized\n"},
};

#endif // PUFFIN_HARNESS_SSH_OPENSSH_KEYS_H
