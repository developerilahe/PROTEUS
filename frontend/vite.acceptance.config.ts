import fs from 'node:fs';
import {defineConfig, mergeConfig, type ViteDevServer} from 'vite';
import base from './vite.config';

export default defineConfig(async (env) => {
  const e = process.env;
  if (e.PROTEUS_ACCEPTANCE_MODE !== 'disposable-local' ||
      e.PROTEUS_API_TARGET !== 'http://127.0.0.1:8000' ||
      e.PROTEUS_ACCEPTANCE_ORIGIN !== 'http://127.0.0.1:3000' ||
      !e.PROTEUS_ACCEPTANCE_NONCE || e.PROTEUS_ACCEPTANCE_NONCE.length < 32 ||
      !e.PROTEUS_ACCEPTANCE_RECEIPT ||
      Object.entries(e).some(([k, v]) => v && /^(https?_proxy|all_proxy|vite_api_base_url)$/i.test(k))) {
    throw new Error('Acceptance environment rejected');
  }
  const backend = JSON.parse(fs.readFileSync(e.PROTEUS_ACCEPTANCE_RECEIPT + '.backend', 'utf8'));
  if (backend.nonce !== e.PROTEUS_ACCEPTANCE_NONCE || backend.database_verified !== true ||
      Date.now() / 1000 - backend.created > 3600) throw new Error('Unverified acceptance backend');
  const config = await (typeof base === 'function' ? base(env) : base);
  return mergeConfig(config, {
    server: {host: '127.0.0.1', port: 3000, strictPort: true, allowedHosts: ['127.0.0.1']},
    plugins: [{
      name: 'disposable-acceptance-receipt',
      configureServer(server: ViteDevServer) {
        const proxies = server.config.server.proxy ?? {};
        const proxy = proxies['/api'];
        if (Object.keys(proxies).length !== 1 || typeof proxy !== 'object' ||
            proxy.target !== 'http://127.0.0.1:8000') throw new Error('Hosted proxy rejected');
        server.httpServer?.once('listening', () => {
          fs.writeFileSync(e.PROTEUS_ACCEPTANCE_RECEIPT!, JSON.stringify({
            ...backend, nonce: e.PROTEUS_ACCEPTANCE_NONCE, created: Date.now() / 1000,
            frontend: 'http://127.0.0.1:3000', api: proxy.target,
            host: server.config.server.host, proxy_count: Object.keys(proxies).length, pid: process.pid,
          }));
        });
      },
    }],
  });
});
