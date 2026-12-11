import { RELEASE_CONFIG, type ReleaseInfo } from '../data/content';

interface GitHubAsset {
  name?: string;
  size?: number;
  browser_download_url?: string;
  digest?: string;
}

interface GitHubReleaseResponse {
  tag_name?: string;
  assets?: GitHubAsset[];
}

export async function fetchLatestRelease(signal?: AbortSignal): Promise<ReleaseInfo> {
  if (typeof window === 'undefined' || !window.fetch || window.location.protocol === 'file:') {
    return RELEASE_CONFIG.fallback;
  }

  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), 3500);
  const onAbort = () => controller.abort();
  signal?.addEventListener('abort', onAbort, { once: true });

  try {
    const resp = await fetch(RELEASE_CONFIG.githubApiLatestUrl, {
      headers: { Accept: 'application/vnd.github+json' },
      signal: controller.signal,
    });
    if (!resp.ok) return RELEASE_CONFIG.fallback;

    const data = (await resp.json()) as GitHubReleaseResponse;
    if (!data?.tag_name) return RELEASE_CONFIG.fallback;

    const exeAsset = Array.isArray(data.assets)
      ? data.assets.find((a) => a && a.name === RELEASE_CONFIG.assetName)
      : undefined;

    const sizeMbRaw =
      typeof exeAsset?.size === 'number' && exeAsset.size > 0
        ? (exeAsset.size / (1024 * 1024)).toFixed(1)
        : RELEASE_CONFIG.fallback.sizeMbRaw;

    const sha256 =
      typeof exeAsset?.digest === 'string' && exeAsset.digest.startsWith('sha256:')
        ? exeAsset.digest.slice(7)
        : RELEASE_CONFIG.fallback.sha256;

    return {
      version: data.tag_name,
      sizeMbRaw,
      downloadUrl: exeAsset?.browser_download_url || RELEASE_CONFIG.fallback.downloadUrl,
      sha256,
      manifestVersion: RELEASE_CONFIG.fallback.manifestVersion,
    };
  } catch {
    return RELEASE_CONFIG.fallback;
  } finally {
    window.clearTimeout(timeoutId);
    signal?.removeEventListener('abort', onAbort);
  }
}
