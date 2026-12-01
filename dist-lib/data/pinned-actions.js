/**
 * Real commit SHAs resolved live via GitHub Git Refs API (git/ref/tags/<tag>).
 */
export const PINNED_ACTIONS_REGISTRY = {
    'actions/checkout': {
        action: 'actions/checkout',
        tags: {
            v4: '11d5960a326750d5838078e36cf38b85af677262',
            'v4.2.2': '11d5960a326750d5838078e36cf38b85af677262',
        },
        latestTag: 'v4',
        latestSha: '11d5960a326750d5838078e36cf38b85af677262',
        verifiedAt: '2026-12-01',
    },
    'actions/setup-node': {
        action: 'actions/setup-node',
        tags: {
            v4: '49933ea5288caeca8642d1e84afbd3f7d6820020',
        },
        latestTag: 'v4',
        latestSha: '49933ea5288caeca8642d1e84afbd3f7d6820020',
        verifiedAt: '2026-12-01',
    },
    'actions/setup-python': {
        action: 'actions/setup-python',
        tags: {
            v5: 'a26af69be951a213d495a4c3e4e4022e16d87065',
        },
        latestTag: 'v5',
        latestSha: 'a26af69be951a213d495a4c3e4e4022e16d87065',
        verifiedAt: '2026-12-01',
    },
    'actions/setup-go': {
        action: 'actions/setup-go',
        tags: {
            v5: '40f1582b2485089dde7abd97c1529aa768e1baff',
        },
        latestTag: 'v5',
        latestSha: '40f1582b2485089dde7abd97c1529aa768e1baff',
        verifiedAt: '2026-12-01',
    },
    'actions/upload-artifact': {
        action: 'actions/upload-artifact',
        tags: {
            v4: 'ea165f8d65b6e75b540449e92b4886f43607fa02',
        },
        latestTag: 'v4',
        latestSha: 'ea165f8d65b6e75b540449e92b4886f43607fa02',
        verifiedAt: '2026-12-01',
    },
    'actions/download-artifact': {
        action: 'actions/download-artifact',
        tags: {
            v4: 'd3f86a106a0bac45b974a628896c90dbdf5c8093',
        },
        latestTag: 'v4',
        latestSha: 'd3f86a106a0bac45b974a628896c90dbdf5c8093',
        verifiedAt: '2026-12-01',
    },
    'actions/cache': {
        action: 'actions/cache',
        tags: {
            v4: '0057852bfaa89a56745cba8c7296529d2fc39830',
        },
        latestTag: 'v4',
        latestSha: '0057852bfaa89a56745cba8c7296529d2fc39830',
        verifiedAt: '2026-12-01',
    },
    'actions/upload-pages-artifact': {
        action: 'actions/upload-pages-artifact',
        tags: {
            v3: '56afc609e74202658d3ffba0e8f6dda462b719fa',
        },
        latestTag: 'v3',
        latestSha: '56afc609e74202658d3ffba0e8f6dda462b719fa',
        verifiedAt: '2026-12-01',
    },
    'actions/deploy-pages': {
        action: 'actions/deploy-pages',
        tags: {
            v4: 'd6db90164ac5ed86f2b6aed7e0febac5b3c0c03e',
        },
        latestTag: 'v4',
        latestSha: 'd6db90164ac5ed86f2b6aed7e0febac5b3c0c03e',
        verifiedAt: '2026-12-01',
    },
    'github/codeql-action': {
        action: 'github/codeql-action',
        tags: {
            v3: '74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6',
        },
        latestTag: 'v3',
        latestSha: '74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6',
        verifiedAt: '2026-12-01',
    },
};
export function resolvePinnedSha(usesRef) {
    const clean = usesRef.trim().replace(/^['"]|['"]$/g, '');
    const atIdx = clean.indexOf('@');
    if (atIdx <= 0)
        return null;
    const repoAndSub = clean.slice(0, atIdx);
    const ref = clean.slice(atIdx + 1).trim();
    if (/^[0-9a-f]{40}$/i.test(ref))
        return null;
    const segments = repoAndSub.split('/');
    const baseRepo = segments.length >= 2 ? `${segments[0]}/${segments[1]}` : repoAndSub;
    const entry = PINNED_ACTIONS_REGISTRY[repoAndSub] ?? PINNED_ACTIONS_REGISTRY[baseRepo];
    if (!entry)
        return null;
    const matchedSha = entry.tags[ref] ?? entry.latestSha;
    const tagLabel = entry.tags[ref] ? ref : entry.latestTag;
    return {
        actionSlug: repoAndSub,
        currentRef: ref,
        sha: matchedSha,
        tagLabel,
    };
}
