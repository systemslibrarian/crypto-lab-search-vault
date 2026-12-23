/**
 * The exhibit strip in index.html is a jump menu: one in-page link per exhibit.
 * This marks the link of the exhibit being read with aria-current="true": the
 * exhibit whose top most recently passed a line just under the sticky top bar,
 * where a strip link lands it (scroll-margin-top in styles.css).
 */
export function mountExhibitStrip(root: ParentNode = document): void {
  const links = Array.from(root.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item[href^="#"]'));
  if (links.length === 0) return;

  const update = (): void => {
    const bar = document.querySelector('.cl-topbar');
    const line = (bar ? bar.getBoundingClientRect().bottom : 0) + 32;
    let current: HTMLAnchorElement | null = null;
    let currentTop = -Infinity;
    for (const link of links) {
      const target = document.getElementById(link.hash.slice(1));
      if (!target) continue;
      const top = target.getBoundingClientRect().top;
      const scrollMargin = parseFloat(getComputedStyle(target).scrollMarginTop) || 0;
      if (top > Math.max(line, scrollMargin + 1)) continue;
      if (current === null || top > currentTop + 1) {
        current = link;
        currentTop = top;
      }
    }
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  // Browsers fire scroll at most once per frame, so update needs no throttle.
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  window.addEventListener('hashchange', update);
  update();
}
