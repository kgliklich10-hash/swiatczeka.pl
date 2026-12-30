import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { cookies } from 'next/headers';

const cookieName = 'swiatczeka_session';
const sessionDuration = 60 * 60 * 24 * 14;

// Jedyne konto administratora. W repozytorium jest tylko hash hasła (scrypt), nie samo hasło.
const ADMIN_EMAIL = 'kgliklich10@gmail.com';
const ADMIN_SALT = Buffer.from('a9612368c77807c5d84cf4335466863b', 'hex');
const ADMIN_HASH = Buffer.from('17074b871114540f6614785ab6d00527578870d806c933c601852c841b755f99', 'hex');

function sessionSecret() {
  const explicit = process.env.SESSION_SECRET;
  if (explicit && explicit.length >= 32) return explicit;
  // Bez SESSION_SECRET używamy sekretu pochodnego od tokenu Vercel Blob (niedostępnego w repozytorium).
  const fallback = process.env.BLOB_READ_WRITE_TOKEN;
  if (fallback) return createHash('sha256').update(`swiatczeka-session:${fallback}`).digest('hex');
  throw new Error('Brak SESSION_SECRET.');
}

function signature(payload: string) {
  const secret = sessionSecret();
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

function safeEqual(left: string, right: string) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function isAdmin() {
  const value = (await cookies()).get(cookieName)?.value;
  if (!value) return false;
  const [expiresAt, nonce, providedSignature] = value.split('.');
  if (!expiresAt || !nonce || !providedSignature || Number(expiresAt) < Date.now()) return false;
  try {
    return safeEqual(signature(`${expiresAt}.${nonce}`), providedSignature);
  } catch {
    return false;
  }
}

export function verifyCredentials(email: string, password: string) {
  const emailOk = safeEqual(email.trim().toLowerCase(), ADMIN_EMAIL);
  // Telefony i menedżery haseł lubią dokleić spację na końcu – tolerujemy ją.
  const normalized = password.normalize('NFC').trim();
  const hash = scryptSync(normalized, ADMIN_SALT, ADMIN_HASH.length);
  return timingSafeEqual(hash, ADMIN_HASH) && emailOk;
}

export async function createAdminSession() {
  const expiresAt = Date.now() + sessionDuration * 1000;
  const nonce = randomBytes(18).toString('base64url');
  const payload = `${expiresAt}.${nonce}`;
  (await cookies()).set(cookieName, `${payload}.${signature(payload)}`, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/',
    maxAge: sessionDuration,
  });
}

export async function clearAdminSession() {
  (await cookies()).delete(cookieName);
}