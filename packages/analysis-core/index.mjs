import { sliceSource } from './slicing.mjs';
import { normalizeLines } from './normalization.mjs';
import { createScorer } from './scoring.mjs';

export function createAnalyzer(modelData) {
  const { encodeTokens, scoreTokens, flagScore } = createScorer(modelData);

  function analyzeSlice(lines) {
    const tokens = normalizeLines(lines);
    const ids = encodeTokens(tokens);
    // The frozen scorer accepts tokens and performs its own encoding.
    const score = scoreTokens(tokens);
    return { tokens, ids, score, flag: flagScore(score) };
  }

  function analyzeSource(sourceText) {
    if (typeof sourceText !== 'string') throw new TypeError('Expected source text');
    const a = sliceSource(sourceText);
    const candidates = a.cands.map(k => {
      const slice = k.sl.map(([i, role]) => ({
        lineIndex: i, lineNumber: i + 1, role,
        raw: a.raw[i], clean: a.clean[i]
      }));
      return {
        id: k.id, category: k.cat, trigger: k.tok,
        lineIndex: k.line, lineNumber: k.line + 1, slice,
        ...analyzeSlice(slice.map(line => line.clean))
      };
    });
    return { candidates };
  }

  return Object.freeze({ analyzeSource, analyzeSlice });
}
