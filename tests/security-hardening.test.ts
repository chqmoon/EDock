import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import test from 'node:test';
import { parseDocument } from 'yaml';
import { APP_CATALOG } from '../shared/catalog';

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edock-sec-162-'));
process.env.EDOCK_DATA_DIR = dataDir;
process.env.EDOCK_PASSWORD = 'security-hardening-test-password';
process.env.EDOCK_SESSION_SECRET = 'security-hardening-session-secret';
process.env.EDOCK_HOST_DATA_ROOT = '/srv/docker';
process.env.EDOCK_ALLOWED_HOST_PATHS = '/srv/docker,/srv/media';

async function modules() {
  return {
    auth: await import('../server/auth'),
    compose: await import('../server/compose'),
    docker: await import('../server/docker'),
    outbound: await import('../server/outbound'),
    paths: await import('../server/paths'),
    research: await import('../server/research'),
    routes: await import('../server/routes'),
    store: await import('../server/store'),
    template: await import('../server/template'),
  };
}

test('1.6.2：配置导入与设置修改共用危险目录/加速器/AI 地址校验，读取时兜底清洗旧数据', async () => {
  const { store } = await modules();
  const dangerous = [
    { settings: { dataRoot: '/share/Container', allowedHostPaths: ['/etc', '/'] } },
    { settings: { dataRoot: '/share/Container', allowedHostPaths: ['/home'] } },
    { settings: { dataRoot: '/share/Container', allowedHostPaths: ['/srv/media\n    privileged: true'] } },
    { settings: { mirror: 'http://evil.example', customMirror: 'http://evil.example' } },
    { settings: { mirror: 'custom', customMirror: 'http://evil.example' } },
    { settings: { ai: { baseUrl: 'file:///etc/passwd', model: 'x' } } },
  ];
  for (const payload of dangerous) {
    assert.throws(() => store.importData(payload), undefined, `必须拒绝：${JSON.stringify(payload)}`);
  }
  // 合法导出回环仍可用，且导入会把 dataRoot 自动加入白名单。
  const ok = store.importData({ settings: { dataRoot: '/srv/docker', allowedHostPaths: ['/srv/media'] } });
  assert.equal(ok.apps, 0);
  assert.ok(store.getSettings().allowedHostPaths.includes('/srv/media'));

  // 旧版被污染的 settings.json 在读取时也必须失效。
  const settingsFile = path.join(dataDir, 'settings.json');
  const current = JSON.parse(fs.readFileSync(settingsFile, 'utf8')) as Record<string, unknown>;
  fs.writeFileSync(settingsFile, JSON.stringify({
    ...current,
    mirror: 'evil-mirror',
    ai: { baseUrl: 'file:///etc/passwd', apiKey: '', model: 'm' },
    allowedHostPaths: ['/etc', '/', '/srv/media', '/srv/docker'],
  }), { mode: 0o600 });
  const safe = store.getSettings();
  assert.equal(safe.mirror, 'docker.m.daocloud.io');
  assert.equal(safe.ai.baseUrl, '');
  assert.deepEqual(safe.allowedHostPaths.sort(), ['/srv/docker', '/srv/media']);
});

test('1.6.2：高危能力边界与验证报告安全声明与真实运行配置一致', async () => {
  const { routes, template } = await modules();
  const base = {
    id: 'sec-priv', name: 'Sec Priv', image: 'example/app:1',
    ports: [{ host: 8080, container: 8080 }],
    volumes: [{ path: 'data', mount: '/data' }],
    env: {},
  };
  const priv = template.sanitizeTemplate({ ...base, privileged: true, devices: ['/dev/dri:/dev/dri:rwm'] }, 'custom', {
    allowPrivileged: true, allowDevices: true,
  });
  assert.doesNotThrow(() => routes.assertHighPrivilegeBoundary(priv));
  const checks = routes.validationStaticChecks(priv);
  assert.match(checks[2], /privileged/);
  assert.match(checks[2], /不再叠加 CapDrop ALL/);
  assert.match(checks[2], /宿主设备透传/);
  assert.doesNotMatch(checks[2], /仅挂载 socket，容器 CapDrop ALL/);
  const socket = template.sanitizeTemplate({ ...base, dockerSocket: true }, 'custom', { allowDockerSocket: true });
  assert.match(routes.validationStaticChecks(socket)[2], /Docker socket 读写挂载/);
  assert.doesNotMatch(routes.validationStaticChecks(socket)[2], /仅挂载 socket，容器 CapDrop ALL/);

  const both = template.sanitizeTemplate({ ...base, privileged: true, dockerSocket: true }, 'custom', {
    allowPrivileged: true, allowDockerSocket: true,
  });
  assert.throws(() => routes.assertHighPrivilegeBoundary(both), /不能再同时挂载 Docker socket/);
});

test('1.6.2：Compose 文本两个注入点均被阻断，常规路径输出保持兼容', async () => {
  const { docker, paths, template } = await modules();
  const NL = String.fromCharCode(10);
  const BS = String.fromCharCode(92);
  const evilEnv = `x${BS}"${NL}      privileged: true${NL}      volumes:${NL}        - /:/host-root:rw${NL}      #`;
  const clean = template.sanitizeTemplate({
    id: 'env-inject', name: 'Env Inject', image: 'alpine:3.20',
    ports: [{ host: 18081, container: 80 }],
    env: { INJECT: evilEnv },
  }, 'custom');
  assert.equal(clean.env.INJECT.includes(NL), false, 'sanitizeTemplate 必须剥离 env 控制字符');
  const compose = docker.generateCompose(clean);
  const service = parseDocument(compose).toJS().services['env-inject'] as Record<string, unknown>;
  assert.equal(service.privileged, undefined);
  assert.equal((service.volumes as unknown[] | undefined)?.length, undefined);

  // 目录覆盖值注入：白名单内路径夹带换行，必须在解析/生成阶段拒绝。
  const jellyfin = APP_CATALOG.find((item) => item.id === 'jellyfin')!;
  assert.throws(() => paths.resolveVolumePath(jellyfin, jellyfin.volumes[0], `/srv/media/a${NL}    privileged: true${NL}    #`), /不合法/);
  const normal = docker.generateCompose(jellyfin);
  assert.match(normal, /- \/srv\/docker\/edock-jellyfin\/config:\/config:rw/, '常规路径输出不得改变');
});

test('1.6.2：privileged 模板的 Compose 往返解析通过，普通模板仍禁止 privileged', async () => {
  const { compose, docker, template } = await modules();
  const base = {
    id: 'priv-roundtrip', name: 'Priv Roundtrip', image: 'example/app:1',
    ports: [{ host: 8080, container: 80 }],
    volumes: [{ path: 'data', mount: '/data' }],
    env: {},
  };
  const privileged = template.sanitizeTemplate({ ...base, privileged: true }, 'custom', { allowPrivileged: true });
  const text = docker.generateCompose(privileged);
  const parsed = compose.parseComposeInstall(privileged, text);
  assert.equal(Object.keys(parsed).length > 0, true);
  const normal = template.sanitizeTemplate(base, 'custom');
  assert.throws(() => compose.parseComposeInstall(normal, text), /UNSAFE_COMPOSE|不允许的字段/);
});

test('1.6.2：镜像架构探测与 registry 校验拒绝内网地址，日志脱敏生效', async () => {
  const { docker, outbound, research } = await modules();
  for (const host of ['127.0.0.1', '192.168.31.1', '10.0.0.1', 'localhost', 'registry.local', '169.254.169.254']) {
    assert.equal(outbound.isPublicRegistryHost(host), false, host);
  }
  assert.equal(outbound.isPublicRegistryHost('registry-1.docker.io'), true);
  assert.equal(outbound.isPublicRegistryHost('ghcr.io'), true);
  const result = await research.inspectImageArchitectures('192.168.31.1/admin');
  assert.equal(result.found, false);
  assert.equal(docker.redactLogSecrets('ADMIN_TOKEN=supersecret123 Bearer abcdefghijkl'), 'ADMIN_TOKEN=[REDACTED] Bearer [REDACTED]');
});

test('1.6.2：畸形 Cookie 不触发 500，会话令牌含随机量且 /api/meta 不泄露宿主路径', async () => {
  const { auth, routes, store } = await modules();
  assert.equal(auth.isAuthenticated({ headers: { cookie: 'edock_session=%E0%A4%A' } } as never), false);
  const res = { cookie: (_name: string, _token: string, opts: { secure?: boolean }) => { lastOpts = opts; } } as never;
  let lastOpts: { secure?: boolean } = {};
  auth.createSession(res, true);
  assert.equal(lastOpts.secure, true);
  const app = express();
  app.use(express.json());
  app.use('/api', routes.apiRouter);
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = (server.address() as { port: number }).port;
  try {
    const meta = await fetch(`http://127.0.0.1:${port}/api/meta`);
    const metaBody = await meta.json() as Record<string, unknown>;
    assert.deepEqual(Object.keys(metaBody).sort(), ['authenticated', 'platform', 'version']);
    assert.equal(meta.headers.get('cache-control'), 'no-store');
    const login = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-requested-with': 'EDock' },
      body: JSON.stringify({ password: process.env.EDOCK_PASSWORD }),
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
    const badImport = await fetch(`http://127.0.0.1:${port}/api/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-requested-with': 'EDock', cookie },
      body: JSON.stringify({ settings: { dataRoot: '/srv/docker', allowedHostPaths: ['/etc', '/'] } }),
    });
    assert.equal(badImport.status, 400);
    assert.ok(store.getSettings().allowedHostPaths.every((p) => p !== '/' && p !== '/etc'));
    const jobs = await fetch(`http://127.0.0.1:${port}/api/jobs`, { headers: { 'x-requested-with': 'EDock', cookie } });
    assert.equal(jobs.headers.get('cache-control'), 'no-store');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
