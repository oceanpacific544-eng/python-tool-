import 'dotenv/config';
import express, { Request, Response } from 'express';
import fs from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  analyzeSingleNumber,
  buildForensicReportBundle,
  ForensicsSecurityEngine,
  ForensicResult,
  formatReportAsCsv,
  formatReportAsTxt,
} from './server/forensicsEngine.ts';
import {
  AbstractIpIntelligenceError,
  lookupIpIntelligence,
} from './server/abstractIpIntelligence.ts';
import { analyzeSocialFootprint } from './server/socialFootprint.ts';

const PORT = 3000;
const engine = new ForensicsSecurityEngine();

const TOOLKIT_ROOT = path.resolve(process.cwd(), 'python_toolkit');
const ALLOWED_TOOLKIT_FILES = [
  'app.py',
  'core/__init__.py',
  'core/metadata_hlr.py',
  'core/osint_pivot.py',
  'core/cdr_engine.py',
  'core/forensics_report.py',
  'templates/dashboard.html',
  'sample_numbers.csv',
  'sample_cdr.csv',
  'requirements.txt',
  'tests/test_analyzer.py',
  '.github/workflows/ci.yml',
  'README.md',
] as const;

function parseNumbersPayload(rawText: string, format: 'csv' | 'json' | 'lines'): string[] {
  if (format === 'json') {
    const parsed = JSON.parse(rawText);
    if (!Array.isArray(parsed)) {
      throw new Error('JSON input must be an array of phone numbers or objects.');
    }
    return parsed
      .map((item) => {
        if (typeof item === 'string' || typeof item === 'number') return String(item).trim();
        if (item && typeof item === 'object') {
          const obj = item as Record<string, unknown>;
          return String(obj.number ?? obj.phone ?? obj.target ?? '').trim();
        }
        return '';
      })
      .filter(Boolean);
  }

  const lines = rawText.split(/\r?\n/);
  const extracted: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const firstCol = line.split(',')[0].replace(/^["']|["']$/g, '').trim();
    if (i === 0 && /^(number|phone|msisdn|target)/i.test(firstCol)) {
      continue;
    }
    if (firstCol) extracted.push(firstCol);
  }
  return extracted;
}

async function startServer() {
  const app = express();
  const httpServer = createHttpServer(app);
  app.use(express.json({ limit: '5mb' }));

  app.post('/api/crypto/handshake', async (req: Request, res: Response) => {
    try {
      const clientPublicJwk = req.body?.clientPublicJwk;
      if (!clientPublicJwk || typeof clientPublicJwk !== 'object') {
        res.status(400).json({ error: 'clientPublicJwk is required.' });
        return;
      }
      const result = await engine.createEcdhSession(clientPublicJwk);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Handshake failed' });
    }
  });

  app.post('/api/analyze', async (req: Request, res: Response) => {
    const started = performance.now();
    let encryptionMode = 'TLS-Only';
    let sessionId: string | undefined;

    try {
      let payload: {
        number?: string;
        region?: string;
        enableOsint?: boolean;
        osintProvider?: string;
        osintApiKey?: string;
      };

      if (req.body?.encrypted === true && req.body?.sessionId) {
        sessionId = String(req.body.sessionId);
        payload = await engine.decryptEnvelope(
          sessionId,
          String(req.body.iv || ''),
          String(req.body.ciphertext || '')
        );
        encryptionMode = 'E2E-AES-256-GCM';
      } else {
        payload = req.body || {};
      }

      const result = await analyzeSingleNumber(String(payload.number || ''), {
        defaultRegion: payload.region || 'US',
        enableOsint: Boolean(payload.enableOsint),
        osintProvider: payload.osintProvider || 'auto',
        osintApiKey: payload.osintApiKey,
      });

      const totalLatency = Number((performance.now() - started).toFixed(2));
      engine.trackMetrics(totalLatency, 1);
      engine.recordAudit(
        'analyze_single',
        result.e164 || result.inputNumber,
        result.error ? 'error' : result.isValidNumber ? 'valid' : 'invalid',
        totalLatency,
        encryptionMode,
        {
          isoRegion: result.isoRegion || 'N/A',
          lineType: result.lineType,
          osintSource: result.osintMetadata.source,
        }
      );

      if (sessionId) {
        const envelope = await engine.encryptEnvelope(sessionId, result);
        res.json({ encrypted: true, envelope });
        return;
      }
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Analysis failed' });
    }
  });

  app.post('/api/batch', async (req: Request, res: Response) => {
    const started = performance.now();
    let encryptionMode = 'TLS-Only';
    let sessionId: string | undefined;

    try {
      let payload: {
        rawText?: string;
        numbers?: string[];
        format?: 'csv' | 'json' | 'lines';
        region?: string;
      };

      if (req.body?.encrypted === true && req.body?.sessionId) {
        sessionId = String(req.body.sessionId);
        payload = await engine.decryptEnvelope(
          sessionId,
          String(req.body.iv || ''),
          String(req.body.ciphertext || '')
        );
        encryptionMode = 'E2E-AES-256-GCM';
      } else {
        payload = req.body || {};
      }

      const numbers = Array.isArray(payload.numbers)
        ? payload.numbers.map((x) => String(x).trim()).filter(Boolean)
        : parseNumbersPayload(String(payload.rawText || ''), payload.format || 'csv');

      if (numbers.length === 0) {
        res.status(400).json({ error: 'No phone numbers found in the provided CSV/JSON stream.' });
        return;
      }
      if (numbers.length > 5000) {
        res.status(400).json({ error: 'Batch limit exceeded (max 5,000 records per request).' });
        return;
      }

      const region = payload.region || 'US';
      const results: ForensicResult[] = new Array(numbers.length);
      const chunkSize = 100;

      for (let i = 0; i < numbers.length; i += chunkSize) {
        const slice = numbers.slice(i, i + chunkSize);
        const batchResults = await Promise.all(
          slice.map((num) => analyzeSingleNumber(num, { defaultRegion: region, enableOsint: false }))
        );
        for (let j = 0; j < batchResults.length; j++) {
          results[i + j] = batchResults[j];
        }
      }

      const durationMs = Number((performance.now() - started).toFixed(2));
      const throughputPerSec = durationMs > 0 ? Number((results.length / (durationMs / 1000)).toFixed(1)) : 0;
      const validCount = results.filter((r) => r.isValidNumber).length;

      engine.trackMetrics(durationMs, results.length, throughputPerSec);
      engine.recordAudit('analyze_batch_stream', 'batch_stream', 'completed', durationMs, encryptionMode, {
        totalRecords: results.length,
        validCount,
        throughputPerSec,
      });

      const responseData = {
        totalProcessed: results.length,
        validCount,
        invalidCount: results.length - validCount,
        durationMs,
        throughputPerSec,
        results,
      };

      if (sessionId) {
        const envelope = await engine.encryptEnvelope(sessionId, responseData);
        res.json({ encrypted: true, envelope });
        return;
      }
      res.json(responseData);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Batch processing failed' });
    }
  });

  app.post('/api/export', (req: Request, res: Response) => {
    const records = Array.isArray(req.body?.records) ? (req.body.records as ForensicResult[]) : [];
    const format = String(req.body?.format || 'json').toLowerCase();
    const caseId = String(req.body?.caseId || 'CASE-DF-2026').replace(/[^a-zA-Z0-9_-]/g, '');

    if (!records.length) {
      res.status(400).json({ error: 'No forensic records supplied for export.' });
      return;
    }

    const bundle = buildForensicReportBundle(records, caseId || 'CASE-DF-2026');
    engine.recordAudit('export_forensic_report', 'batch_report', 'exported', 1.2, 'SHA-256-Signed', {
      format,
      recordCount: records.length,
      sha256Prefix: bundle.chainOfCustody.payloadDigest.slice(0, 16),
    });

    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${bundle.caseId}.csv"`);
      res.send(formatReportAsCsv(records, bundle.caseId));
      return;
    }
    if (format === 'txt') {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${bundle.caseId}.txt"`);
      res.send(formatReportAsTxt(records, bundle.caseId));
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${bundle.caseId}.json"`);
    res.send(JSON.stringify(bundle, null, 2));
  });

  app.get('/api/audit', (_req: Request, res: Response) => {
    res.json({
      chainIntact: engine.verifyAuditChain(),
      entries: engine.getAuditEntries(100),
    });
  });

  app.get('/api/health/metrics', (_req: Request, res: Response) => {
    res.json(engine.getHealthMetrics());
  });

  app.get('/api/ip-intelligence', async (req: Request, res: Response) => {
    const started = performance.now();
    const rawIp = typeof req.query.ip_address === 'string' ? req.query.ip_address : '';

    try {
      const result = await lookupIpIntelligence(rawIp);
      const latencyMs = Number((performance.now() - started).toFixed(2));
      engine.trackMetrics(latencyMs, 1);
      engine.recordAudit('ip_intelligence_lookup', 'ip_lookup', 'completed', latencyMs, 'TLS-Only', {
        ipVersion: result.ipVersion,
        countryCode: result.location.countryCode ?? 'unavailable',
      });
      res.json(result);
    } catch (err) {
      const latencyMs = Number((performance.now() - started).toFixed(2));
      if (err instanceof AbstractIpIntelligenceError) {
        engine.recordAudit('ip_intelligence_lookup', 'ip_lookup', err.code.toLowerCase(), latencyMs, 'TLS-Only', {
          statusCode: err.statusCode,
        });
        res.status(err.statusCode).json({ error: err.message, code: err.code });
        return;
      }
      engine.recordAudit('ip_intelligence_lookup', 'ip_lookup', 'error', latencyMs, 'TLS-Only', {});
      res.status(502).json({ error: 'Unexpected IP intelligence lookup failure.', code: 'UPSTREAM_ERROR' });
    }
  });

  app.post('/api/social-footprint', async (req: Request, res: Response) => {
    const started = performance.now();
    let encryptionMode = 'TLS-Only';
    let sessionId: string | undefined;

    try {
      let payload: { email?: string; username?: string; phone?: string };
      if (req.body?.encrypted === true && req.body?.sessionId) {
        sessionId = String(req.body.sessionId);
        payload = await engine.decryptEnvelope(
          sessionId,
          String(req.body.iv || ''),
          String(req.body.ciphertext || '')
        );
        encryptionMode = 'E2E-AES-256-GCM';
      } else {
        payload = req.body || {};
      }

      const result = await analyzeSocialFootprint({
        email: typeof payload.email === 'string' ? payload.email : undefined,
        username: typeof payload.username === 'string' ? payload.username : undefined,
        phone: typeof payload.phone === 'string' ? payload.phone : undefined,
      });

      const latencyMs = Number((performance.now() - started).toFixed(2));
      engine.trackMetrics(latencyMs, result.summary.totalPlatformsChecked);
      engine.recordAudit(
        'social_footprint_scan',
        payload.phone ? payload.phone : 'identity_scan',
        'completed',
        latencyMs,
        encryptionMode,
        {
          checked: result.summary.totalPlatformsChecked,
          found: result.summary.foundCount,
          hasEmail: Boolean(result.query.email),
          hasUsername: Boolean(result.query.username),
        }
      );

      if (sessionId) {
        const envelope = await engine.encryptEnvelope(sessionId, result);
        res.json({ encrypted: true, envelope });
        return;
      }
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Social footprint scan failed.',
      });
    }
  });

  app.get('/api/toolkit/files', async (_req: Request, res: Response) => {
    try {
      const files = await Promise.all(
        ALLOWED_TOOLKIT_FILES.map(async (relPath) => {
          const resolved = path.resolve(TOOLKIT_ROOT, relPath);
          if (!resolved.startsWith(TOOLKIT_ROOT + path.sep)) {
            throw new Error('Invalid file path');
          }
          const content = await fs.readFile(resolved, 'utf-8');
          return { path: relPath, content };
        })
      );
      res.json({ files });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to read toolkit files' });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
        ws: { server: httpServer },
        allowedHosts: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`TraceGrid Forensics Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
