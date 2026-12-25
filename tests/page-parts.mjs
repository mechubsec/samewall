import assert from 'node:assert/strict';

/**
 * Split the built page into its two scripts and everything else, by the exact tags that build.mjs writes.
 * A script element of any other form, in any case, fails.
 * @param {string} html
 * @returns {{markup: string, engineBlock: string, main: string}}
 */
export function partsOf(html) {
  const cut = (text, open) => {
    const [before, rest] = splitOnce(text, open);
    return [before, ...splitOnce(rest, '</script>')];
  };
  const [head, engineBlock, afterEngine] = cut(html, '<script type="text/plain" id="engine">');
  const [between, main, tail] = cut(afterEngine, '<script>');
  const markup = head + between + tail;
  assert.doesNotMatch(markup, /<\/?script/i, 'the page has another script element');
  return { markup, engineBlock, main };
}

function splitOnce(text, mark) {
  const at = text.indexOf(mark);
  assert.ok(at >= 0, `the page has no ${mark}`);
  return [text.slice(0, at), text.slice(at + mark.length)];
}
