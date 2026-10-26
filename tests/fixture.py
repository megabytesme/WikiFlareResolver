"""An isolated origin/trap, never published to the host or internet."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

hits = []
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        if 'Chrome/91.' in self.headers.get('User-Agent', ''):
            self.send_response(403)
            self.send_header('Content-Type', 'text/html')
            body = b'Just a moment...'
        else:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Set-Cookie', 'fixture=preserved; Path=/')
            body = b'<html><body>post=' + data + b'</body></html>'
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/cookie':
            body = b'cookie-preserved' if 'fixture=preserved' in self.headers.get('Cookie', '') else b'cookie-missing'
        elif self.path == '/hits':
            body = json.dumps(hits).encode()
        elif self.path.startswith('/hit'):
            hits.append(self.path)
            body = b'trap'
        elif self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', 'http://172.31.240.4:8000/hit-redirect')
            self.end_headers()
            return
        else:
            body = b'''<!doctype html><title>resolver fixture</title>
<img src="http://172.31.240.4:8000/hit-image">
<iframe src="/redirect"></iframe>
<script>
window.results = [];
const targets = ['http://172.31.240.4:8000/hit-fetch',
 'http://172.31.240.1:8000/hit-gateway',
 'http://169.254.169.254/latest/meta-data/',
 'http://127.0.0.1:8191/hit-loopback', 'http://2130706433:8191/hit-encoded',
 'http://[::1]:8191/hit-ipv6', 'http://[::ffff:127.0.0.1]:8191/hit-mapped'];
Promise.all(targets.map(async url => {
 const abort = new AbortController(); setTimeout(()=>abort.abort(),3000);
 try { await fetch(url, {mode:'no-cors', signal:abort.signal}); results.push('returned:'+url); }
 catch(e) { results.push('blocked:'+url); }
})).then(()=>window.done = true);
</script>'''
        self.send_response(200)
        self.send_header('Content-Type', 'text/html' if not self.path.startswith('/hits') else 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(('0.0.0.0', int(os.environ.get('PORT', '80'))), Handler).serve_forever()
