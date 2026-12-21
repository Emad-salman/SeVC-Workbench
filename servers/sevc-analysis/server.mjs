import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod/v4';
import { createAnalyzer } from '../../packages/analysis-core/index.mjs';

const MODEL_SHA256 =
  '8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a';

// This fixed project path is independent of the caller's working directory.
function loadFrozenAnalyzer() {
  const file = new URL('../../artifacts/model/model_weights.json', import.meta.url);
  const bytes = readFileSync(file);
  const actual = createHash('sha256').update(bytes).digest('hex');
  if (actual !== MODEL_SHA256) {
    throw new Error('Frozen model SHA-256 mismatch. Server will not start.');
  }
  return createAnalyzer(JSON.parse(bytes.toString('utf8')));
}

function makeServer(analyzer) {
  const server = new McpServer({ name: 'sevc-analysis', version: '0.1.0' });

  server.registerTool(
    'analyze_source',
    {
      description:
        'Analyze C/C++ source text with the frozen SeVC BiGRU. Returns candidate ' +
        'slices, locations, scores, and verdicts. The source is never executed.',
      inputSchema: z.strictObject({ source: z.string() }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      }
    },
    async ({ source }) => {
      try {
        // The verified core owns detection, slicing, normalization and scoring.
        const result = analyzer.analyzeSource(source);
        const flagged = result.candidates.filter(c => c.flag).length;

        return {
          structuredContent: result,
          content: [{
            type: 'text',
            text: `Candidate slices: ${result.candidates.length}; flagged: ${flagged}.`
          }]
        };
      } catch {
        // Return a tool error without logging or echoing the submitted source.
        return {
          isError: true,
          content: [{ type: 'text', text: 'SeVC analysis could not complete.' }]
        };
      }
    }
  );

  return server;
}

try {
  // Once per process, before accepting requests. All calls reuse this analyzer.
  const analyzer = loadFrozenAnalyzer();
  await serveStdio(() => makeServer(analyzer));
} catch (error) {
  console.error('[sevc-analysis] Startup failed:', error.message);
  process.exitCode = 1;
}