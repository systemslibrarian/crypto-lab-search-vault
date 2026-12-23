import './styles.css';
import { renderAttack } from './ui/attack-view';
import { renderBuild } from './ui/build';
import { renderChallenge } from './ui/challenge';
import { renderCompare } from './ui/compare';
import { renderConjunctive } from './ui/conjunctive';
import { el } from './ui/dom';
import { mountExhibitStrip } from './ui/exhibit-strip';
import { renderFuzzy } from './ui/fuzzy';
import { renderIntro } from './ui/intro';
import { renderLeakage } from './ui/leakage-view';
import { renderMuse } from './ui/muse';
import { renderPeks } from './ui/peks';
import { renderScope } from './ui/scope';
import { renderSearch } from './ui/search';
import { initState } from './ui/state';
import { ConjunctiveLesson } from './oxt/lesson';
import { FuzzySearchLesson } from './fuzzy/lesson';
import { mountSearchVaultChallenge } from './student-challenge';

const mount = document.getElementById('exhibits')!;
const status = el('p', { role: 'status', text: 'Preparing Search Vault.' });
const retry = el('button', { type: 'button', class: 'primary', hidden: true }, 'Retry setup');
mount.append(el('div', { class: 'panel', id: 'vault-startup' }, status, retry));

async function start(): Promise<void> {
  if (retry.hasAttribute('aria-disabled')) return;
  retry.setAttribute('aria-disabled', 'true');
  status.textContent = 'Preparing Search Vault.';

  // Wait for all setup work to finish before retrying. The vault and lessons
  // are only displayed when all three initializers succeed.
  const [vault, conjunctiveLesson, fuzzyLesson] = await Promise.allSettled([
    initState(),
    ConjunctiveLesson.create(),
    FuzzySearchLesson.create(),
  ]);
  if (vault.status === 'rejected' || conjunctiveLesson.status === 'rejected' || fuzzyLesson.status === 'rejected') {
    status.textContent = 'Search Vault couldn’t start. Try setup again.';
    retry.hidden = false;
    retry.removeAttribute('aria-disabled');
    return;
  }

  const returnFocus = document.activeElement === retry;
  const intro = renderIntro();
  mount.replaceChildren(
    intro,
    renderBuild(),
    renderSearch(),
    renderLeakage(),
    renderAttack(),
    renderChallenge(),
    renderCompare(),
    renderConjunctive(conjunctiveLesson.value),
    renderPeks(),
    renderFuzzy(fuzzyLesson.value),
    renderMuse(),
    renderScope(),
  );
  if (returnFocus) {
    const heading = intro.querySelector('h2')!;
    heading.tabIndex = -1;
    heading.focus();
  }
}

function startChallenge(): void {
  const challenge = document.getElementById('challenge')!;
  mountSearchVaultChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
  // The browser looked for #challenge, or an exhibit linked from the strip, before the exhibits were drawn, so go there again.
  const target = /^#(challenge|exhibit-\d+)$/.test(location.hash) ? document.getElementById(location.hash.slice(1)) : null;
  if (target) target.scrollIntoView({ block: 'start' });
}

retry.addEventListener('click', () => void start());
// The Challenge does not need the vault above. It waits only until the page has its final height.
void start().finally(() => {
  startChallenge();
  mountExhibitStrip();
});
