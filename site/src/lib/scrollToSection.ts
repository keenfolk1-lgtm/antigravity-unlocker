/**
 * Crisp instant section jump without sluggish smooth-scroll.
 * Compensates for sticky header height.
 */
export function jumpToSection(hashOrId: string, updateHistory = true): void {
  const id = hashOrId.startsWith('#') ? hashOrId.slice(1) : hashOrId;
  if (!id || id === 'top') {
    window.scrollTo({ top: 0, behavior: 'auto' });
    if (updateHistory && window.location.hash !== '#top') {
      try {
        history.pushState(null, '', '#top');
      } catch {
        // ignore
      }
    }
    return;
  }

  const target = document.getElementById(id);
  if (!target) return;

  const header = document.querySelector<HTMLElement>('.site-header');
  const headerH = header ? header.getBoundingClientRect().height : 60;
  const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
  const rawTop = target.getBoundingClientRect().top + window.scrollY - (headerH + 16);
  const targetY = Math.max(0, Math.min(maxScroll, Math.round(rawTop)));

  window.scrollTo({ top: targetY, behavior: 'auto' });

  if (updateHistory && window.location.hash !== `#${id}`) {
    try {
      history.pushState(null, '', `#${id}`);
    } catch {
      // ignore
    }
  }
}
