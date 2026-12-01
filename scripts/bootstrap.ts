/**
 * Prepara un clon recién descargado para correr en local (idempotente: nunca sobrescribe):
 *   .data/jwt.pem              clave ES256 que firma access tokens y checkpoints de auditoría
 *   .data/secrets-master.key   llave AES-256 que cifra las credenciales guardadas en la base
 *   .env                       copia de .env.example (modo memoria, datos demo)
 *
 *   pnpm bootstrap
 */
import { randomBytes } from 'node:crypto';
import { copyFile, mkdir, stat, writeFile } from 'node:fs/promises';
import { exportPKCS8, generateKeyPair } from 'jose';

const exists = (path: string) =>
  stat(path).then(
    () => true,
    () => false,
  );

async function ensure(path: string, label: string, create: () => Promise<void>): Promise<void> {
  if (await exists(path)) {
    console.log(`  · ${path} ya existe (${label}) — se conserva`);
    return;
  }
  await create();
  console.log(`  ✔ ${path} creado (${label})`);
}

await mkdir('.data', { recursive: true });
console.log('Preparando el entorno local…');
await ensure('.data/jwt.pem', 'clave de firma ES256', async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  // 0644: el contenedor (usuario node) la lee como Docker secret. Solo para desarrollo local.
  await writeFile('.data/jwt.pem', await exportPKCS8(privateKey), { mode: 0o644 });
});
await ensure('.data/secrets-master.key', 'llave maestra de secretos', async () => {
  await writeFile('.data/secrets-master.key', `${randomBytes(32).toString('base64')}\n`, { mode: 0o644 });
});
await ensure('.env', 'configuración local', () => copyFile('.env.example', '.env'));
console.log('\nListo. Siguiente paso: docker compose up -d --build   (o ver README → «Sin Docker»)');
