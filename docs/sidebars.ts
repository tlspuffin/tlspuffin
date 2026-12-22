import type { SidebarsConfig } from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
    docs: [
        'overview',
        'guides/quickstart',
        {
            type: 'category',
            label: 'Getting Started',
            collapsed: false,
            items: [
                'guides/getting-started/introduction',
                'guides/getting-started/installation',
                'guides/getting-started/building-openssl',
                'guides/getting-started/fuzzing-openssl',
                'guides/getting-started/replaying-traces',
                'guides/getting-started/differential-fuzzing',
            ],
        },
        {
            type: 'category',
            label: 'Reference Manual',
            collapsed: false,
            items: [
                'references/support-matrix',
                'references/mk_vendor',
                'references/executable-cli'
            ],
        },
        {
            type: 'category',
            label: 'Developer Documentation',
            collapsed: false,
            items: [
                'developer/overview',
                'developer/build',
                'developer/howto',
                'developer/integrating-a-protocol',
                'developer/agent-configuration',
                'developer/matching-conversation',
                'developer/record-layer',
                'developer/alerts',
                'developer/benchmarks',
                'developer/differential-fuzzing',
                'developer/mutations',
                'developer/mapper-crypto',
                'developer/identities',
                'developer/x509',
            ],
        }
    ],
};

export default sidebars;
