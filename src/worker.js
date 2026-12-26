// The engine side of the page. It runs in a Web Worker, so the page stays responsive and Stop can end it.
import { compareFirewalls } from './compare.js';
import { readConfig } from './readers/index.js';
import { toMarkdown } from './report.js';

// One config rule can be several model rules with the same lines; people count it once.
const countRules = (firewall) => new Set(firewall.stages.flatMap((stage) => stage.rules).filter((rule) => !rule.builtIn).map((rule) => rule.lines.join() || rule.name)).size;

self.onmessage = ({ data }) => {
  let side = null;
  let firstStage = 0;
  try {
    const [left, right] = ['left', 'right'].map((each) => {
      side = each;
      const { text, context } = data[each];
      const firewall = readConfig(text, { context });
      self.postMessage({ type: 'read', side, vendor: firewall.vendor, rules: countRules(firewall) });
      // The report does not say which stage a rule is in; the wall needs to know where the first one ends.
      if (side === 'left') firstStage = firewall.stages[0].rules.length;
      return firewall;
    });
    side = null;
    const onProgress = (progress) => self.postMessage({ type: 'progress', text: typeof progress === 'string' ? progress : '' });
    // The texts give the report its changed line numbers; contexts changes what it says about routing tables.
    const texts = { left: data.left.text, right: data.right.text };
    const contexts = Boolean(data.left.context || data.right.context);
    const report = compareFirewalls(left, right, { mapText: data.mapText, onProgress, texts, contexts });
    self.postMessage({ type: 'report', report, markdown: toMarkdown(report), firstStage });
  } catch (error) {
    self.postMessage({ type: 'error', side, message: String(error?.message ?? error), contexts: error?.contexts ?? [] });
  }
};
