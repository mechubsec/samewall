// The engine side of the page. It runs in a Web Worker, so the page stays responsive and Stop can end it.
import { compareFirewalls } from './compare.js';
import { readConfig } from './readers/index.js';
import { toMarkdown } from './report.js';

self.onmessage = ({ data }) => {
  let side = null;
  try {
    const [left, right] = ['left', 'right'].map((each) => {
      side = each;
      const { text, context } = data[each];
      const firewall = readConfig(text, { context });
      self.postMessage({ type: 'read', side, vendor: firewall.vendor, rules: firewall.stages.reduce((sum, stage) => sum + stage.rules.length, 0) });
      return firewall;
    });
    side = null;
    const onProgress = (progress) => self.postMessage({ type: 'progress', text: typeof progress === 'string' ? progress : '' });
    const report = compareFirewalls(left, right, { mapText: data.mapText, onProgress });
    self.postMessage({ type: 'report', report, markdown: toMarkdown(report) });
  } catch (error) {
    self.postMessage({ type: 'error', side, message: String(error?.message ?? error), contexts: error?.contexts ?? [] });
  }
};
