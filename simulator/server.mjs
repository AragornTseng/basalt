import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../dist');
const VICTIM_PORT = 4173;
const ATTACKER_PORT = 4174;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.pdf': 'application/pdf',
  '.zip': 'application/zip',
  '.exe': 'application/octet-stream',
  '.apk': 'application/vnd.android.package-archive'
};

function isHarnessEnabled(req) {
  const url = req.url || '';
  if (url.includes('harness=1')) return true;
  const cookie = req.headers.cookie || '';
  return cookie.includes('bg_harness=1');
}

function isRiskyFilename(filename) {
  const lower = filename.toLowerCase();
  return (
    /\.(pdf|mp4|mkv|docx)\.(exe|scr|lnk|hta|bat|msi|xll|library-ms|scf|url|chm)$/i.test(lower) ||
    /\.(exe|msi|hta|lnk|scr|apk|bat|ps1|vbs|xll|library-ms|searchconnector-ms|scf|url|diagcab|docm|xlsm|chm|mobileconfig|terminal|crx)$/i.test(lower) ||
    (/(chrome|update|codec|player|fix|patch|installer|launcher|driver|plugin|setup)/i.test(lower) &&
      /\.(zip|rar|7z)$/i.test(lower))
  );
}

const HARNESS_HEAD_INJECTION = `
  <script src="/__harness__/mv3-shim.js"></script>
  <script src="/__ext__/isolated-bridge.js"></script>
  <script src="/__ext__/page-guard.js"></script>
`;

const HARNESS_TOOLBAR_INJECTION = `
  <div style="position:fixed;bottom:16px;left:16px;z-index:2147483640;display:flex;gap:8px;font-family:-apple-system,BlinkMacSystemFont,'Noto Sans TC',sans-serif;">
    <a href="/__ext__/ui/popup/popup.html" target="_blank" style="background:#232529;color:#D8DCE2;border:1px solid #32363D;text-decoration:none;padding:6px 12px;border-radius:7px;font-size:12px;font-weight:500;box-shadow:0 4px 12px rgba(0,0,0,.22);">開啟 Popup</a>
    <a href="/__ext__/ui/options/options.html" target="_blank" style="background:#232529;color:#8CA8BF;border:1px solid #32363D;text-decoration:none;padding:6px 12px;border-radius:7px;font-size:12px;font-weight:500;box-shadow:0 4px 12px rgba(0,0,0,.22);">偏好設定與紀錄</a>
  </div>
`;

// 1. Victim Site Server (http://127.0.0.1:4173)
const victimServer = http.createServer((req, res) => {
  const rawUrl = req.url || '/';
  const urlPath = rawUrl.split('?')[0];
  const harness = isHarnessEnabled(req);

  if (rawUrl.includes('harness=1')) {
    res.setHeader('Set-Cookie', 'bg_harness=1; Path=/; SameSite=Lax');
  } else if (rawUrl.includes('harness=0')) {
    res.setHeader('Set-Cookie', 'bg_harness=0; Path=/; Max-Age=0');
  }

  // Serve MV3 harness shim
  if (urlPath === '/__harness__/mv3-shim.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
    fs.createReadStream(path.join(__dirname, 'mv3-shim.js')).pipe(res);
    return;
  }

  // Serve compiled dist/ extension files under /__ext__/ for live browser UI verification
  if (urlPath.startsWith('/__ext__/')) {
    const relExt = urlPath.slice('/__ext__/'.length);
    const fullExt = path.resolve(distDir, relExt);
    if (!fullExt.startsWith(distDir) || !fs.existsSync(fullExt) || fs.statSync(fullExt).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Extension asset not found');
      return;
    }
    const ext = path.extname(fullExt).toLowerCase();
    if (ext === '.html') {
      let html = fs.readFileSync(fullExt, 'utf8');
      html = html.replace('<head>', '<head>\n  <script src="/__harness__/mv3-shim.js"></script>');
      res.writeHead(200, { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(fullExt).pipe(res);
    return;
  }

  // Safe harmless test download endpoint
  if (urlPath.startsWith('/download/')) {
    const rawName = path.basename(decodeURIComponent(urlPath.slice('/download/'.length)));
    const filename = rawName.replace(/["\r\n\\]/g, '_');
    if (harness && isRiskyFilename(filename)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><script src="/__harness__/mv3-shim.js"></script></head><body><script>window.__bgHarnessCheckDownloadUrl(${JSON.stringify(urlPath)});</script></body></html>`);
      return;
    }
    const ext = path.extname(filename).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${filename}"`
    });
    res.end(`BlueGate Safe Test Fixture — harmless text file named ${filename}\n`);
    return;
  }

  // Same-site benign login endpoint
  if (urlPath === '/api/login' && req.method === 'POST') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, message: 'Same-site login succeeded' }));
    return;
  }

  const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const fullPath = path.resolve(__dirname, rel);
  if (!fullPath.startsWith(__dirname) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }

  const ext = path.extname(fullPath).toLowerCase();
  if (ext === '.html' && harness) {
    let html = fs.readFileSync(fullPath, 'utf8');
    html = html.replace('<head>', `<head>${HARNESS_HEAD_INJECTION}`);
    html = html.replace('</body>', `${HARNESS_TOOLBAR_INJECTION}</body>`);
    res.writeHead(200, { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-store' });
    res.end(html);
    return;
  }

  res.writeHead(200, { 'Content-Type': MIME[ext] || 'text/plain; charset=utf-8' });
  fs.createReadStream(fullPath).pipe(res);
});

// 2. Simulated Cross-Site Attacker Collector (http://localhost:4174)
const attackerServer = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', `http://127.0.0.1:${VICTIM_PORT}`);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const urlPath = (req.url || '/').split('?')[0];
  if (/\.(gif|png|webp|jpg|jpeg)$/i.test(urlPath)) {
    // Valid 1x1 transparent GIF so cross-site <img> / CSS url() tests never trigger ERR_BLOCKED_BY_ORB
    const gif1x1 = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
    res.writeHead(200, { 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' });
    res.end(gif1x1);
    return;
  }
  if (urlPath.startsWith('/drop/')) {
    const rawName = path.basename(decodeURIComponent(urlPath.slice('/drop/'.length)));
    const filename = rawName.replace(/["\r\n\\]/g, '_');
    const referer = req.headers.referer || '';
    // If navigated from victim site in harness mode, bounce back to victim warning page
    if (referer.includes('127.0.0.1:4173') && isRiskyFilename(filename)) {
      res.writeHead(302, { Location: `http://127.0.0.1:${VICTIM_PORT}/download/${encodeURIComponent(filename)}` });
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${filename}"`
    });
    res.end(`BlueGate Simulated Cross-Site Dropper Fixture (harmless text): ${filename}\n`);
    return;
  }

  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    console.log(`[Simulated Attacker :${ATTACKER_PORT}] ${req.method} ${req.url} | body=${body.slice(0, 120)}`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ received: true, note: 'If you see this, exfiltration was NOT blocked!' }));
  });
});

victimServer.listen(VICTIM_PORT, '127.0.0.1', () => {
  console.log(`\n[Basalt Simulator] Local test server listening:`);
  console.log(`  Extension test URL: http://127.0.0.1:${VICTIM_PORT}`);
  console.log(`  Harness test URL:   http://127.0.0.1:${VICTIM_PORT}/?harness=1`);
});

attackerServer.listen(ATTACKER_PORT, '127.0.0.1', () => {
  console.log(`  Cross-site collector: http://localhost:${ATTACKER_PORT}\n`);
});
