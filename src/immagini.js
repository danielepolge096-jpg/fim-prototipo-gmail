// Riconoscimento del formato dell'immagine dai primi byte del file, non dal tipo dichiarato dal browser.
const FIRMA_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const BRAND_HEIC = ['heic', 'heix', 'hevc', 'heim', 'heis', 'mif1', 'msf1', 'heif'];

/** @returns {{tipo: string, estensione: string} | null} */
export function riconosciFormato(b) {
  if (!Buffer.isBuffer(b) || b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { tipo: 'image/jpeg', estensione: 'jpg' };
  if (b.subarray(0, 8).equals(FIRMA_PNG)) return { tipo: 'image/png', estensione: 'png' };
  if (b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return { tipo: 'image/webp', estensione: 'webp' };
  if (b.toString('ascii', 4, 8) === 'ftyp' && BRAND_HEIC.includes(b.toString('ascii', 8, 12))) return { tipo: 'image/heic', estensione: 'heic' };
  return null;
}
