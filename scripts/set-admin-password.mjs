// Ustawia nowe hasło do /studio. Do pliku trafia tylko skrót scrypt z nową solą, nigdy samo hasło.
// Użycie: node scripts/set-admin-password.mjs            (hasło wpisywane w terminalu, niewidoczne)
//         node scripts/set-admin-password.mjs --okienko  (okienko macOS, hasło widoczne jako kropki)
import { spawnSync } from 'node:child_process';
import { randomBytes, scryptSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const useDialog = args.includes('--okienko');
const file = args.find((arg) => !arg.startsWith('--')) ?? fileURLToPath(new URL('../src/lib/auth.ts', import.meta.url));
const MIN_LENGTH = 14;

function fail(message) {
  console.error(`\n${message} Nic nie zostało zmienione.`);
  process.exit(1);
}

function askDialog(question) {
  const script = `on run argv
  tell application "System Events"
    activate
    return text returned of (display dialog (item 1 of argv) with title "Świat Czeka: hasło do panelu" default answer "" with hidden answer buttons {"Anuluj", "Dalej"} default button "Dalej" cancel button "Anuluj")
  end tell
end run`;
  const result = spawnSync('osascript', ['-e', script, question], { encoding: 'utf8' });
  if (result.status !== 0) fail(/-128/.test(result.stderr) ? 'Anulowano.' : `Nie udało się otworzyć okienka: ${result.stderr.trim()}`);
  return result.stdout.replace(/\n$/, '');
}

function askHidden(question) {
  if (useDialog) return askDialog(question);
  return new Promise((resolve) => {
    let value = '';
    // Najpierw wyłączamy echo, dopiero potem pytamy: inaczej pierwsze znaki mogłyby się pokazać.
    process.stdin.setRawMode(true);
    process.stdout.write(question);
    process.stdin.setEncoding('utf8');
    process.stdin.resume();
    const onData = (chunk) => {
      for (const char of chunk.replace(/\x1b\[20[01]~/g, '')) {
        if (char === '\u0003') { process.stdin.setRawMode(false); fail('Przerwano.'); }
        if (char === '\r' || char === '\n') {
          process.stdin.off('data', onData);
          process.stdin.pause();
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (char === '\u007f' || char === '\b') value = [...value].slice(0, -1).join('');
        else if (char >= ' ') value += char;
      }
    };
    process.stdin.on('data', onData);
  });
}

if (!useDialog && !process.stdin.isTTY) fail('Uruchom to polecenie w terminalu.');

// Taka sama normalizacja jak w verifyCredentials (src/lib/auth.ts).
const clean = (value) => value.normalize('NFC').trim();

function problemWith(password) {
  if (password.length < MIN_LENGTH) return `Hasło jest za krótkie: ma ${password.length}, a potrzeba min. ${MIN_LENGTH} znaków.`;
  if (password.length > 200) return 'Hasło jest za długie (maks. 200 znaków).';
  return '';
}

let password = '';
for (let notice = ''; ;) {
  const intro = notice ? `${notice}\n\n` : '';
  password = clean(await askHidden(useDialog ? `${intro}Wpisz nowe hasło do /studio (min. ${MIN_LENGTH} znaków):` : `Nowe hasło do /studio (min. ${MIN_LENGTH} znaków, nie będzie widoczne): `));
  let problem = problemWith(password);
  if (!problem && password !== clean(await askHidden(useDialog ? 'Wpisz to samo hasło jeszcze raz:' : 'Powtórz hasło: '))) problem = 'Hasła nie są takie same.';
  if (!problem) break;
  if (!useDialog) fail(problem);
  notice = `${problem} Spróbuj jeszcze raz.`;
}

const salt = randomBytes(16);
const hash = scryptSync(password, salt, 32);
const saltPattern = /(const ADMIN_SALT = Buffer\.from\(')[0-9a-f]+(', 'hex'\))/;
const hashPattern = /(const ADMIN_HASH = Buffer\.from\(')[0-9a-f]+(', 'hex'\))/;
const source = readFileSync(file, 'utf8');
if (!saltPattern.test(source) || !hashPattern.test(source)) fail('Nie znaleziono miejsca na hasło w pliku auth.ts.');
writeFileSync(file, source.replace(saltPattern, `$1${salt.toString('hex')}$2`).replace(hashPattern, `$1${hash.toString('hex')}$2`));
if (useDialog) {
  // To samo hasło trafia do schowka, żeby wkleić je do menedżera haseł i przy logowaniu bez literówki.
  const copied = spawnSync('pbcopy', [], { input: password, env: { ...process.env, LC_CTYPE: 'UTF-8' } }).status === 0;
  if (copied) console.log('Hasło jest w schowku: wklej je do menedżera haseł.');
}
console.log('\nGotowe. Nowe hasło jest zapisane jako skrót. Zacznie działać po wdrożeniu strony.');
