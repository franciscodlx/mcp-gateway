/** Genera una clave ES256 (PKCS#8) para firmar access tokens: `pnpm keys:generate > .data/jwt.pem` */
import { exportPKCS8, generateKeyPair } from 'jose';

const { privateKey } = await generateKeyPair('ES256', { extractable: true });
process.stdout.write(await exportPKCS8(privateKey));
