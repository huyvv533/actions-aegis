export interface PinnedActionEntry {
    action: string;
    tags: Record<string, string>;
    latestTag: string;
    latestSha: string;
    verifiedAt: string;
}
/**
 * Real commit SHAs resolved live via GitHub Git Refs API (git/ref/tags/<tag>).
 */
export declare const PINNED_ACTIONS_REGISTRY: Record<string, PinnedActionEntry>;
export declare function resolvePinnedSha(usesRef: string): {
    actionSlug: string;
    currentRef: string;
    sha: string;
    tagLabel: string;
} | null;
//# sourceMappingURL=pinned-actions.d.ts.map