// PISTIS — registre de vérification des documents émis par FIDAL Notaires (premier envoi, 04/12/2026).
// Cadrage arrêté par JFD le 04/11/2026 (fiche « pistis ») :
//   - outil à part, commun à tous les outils de l'étude ; ARGOS (fiches de synthèse) se branche en premier ;
//   - page publique SANS connexion, affichage minimal : numéro, date de génération, voyant ; ni nom ni contenu ;
//   - vert = authentique ; rouge = altéré ; orange = authentique, mais le site a été modifié depuis (signal court
//     et anonyme envoyé par l'outil émetteur à chaque modification d'un site) ;
//   - numéro du QR aléatoire de 256 bits (64 caractères hexadécimaux) ;
//   - plus de 10 vérifications par minute depuis une même connexion : blocage 15 minutes et alerte à JFD ;
//   - chaque enregistrement est SIGNÉ par l'outil émetteur avec une clé que PISTIS ne possède pas : PISTIS ne garde
//     que la clé publique (variable PISTIS_CLES) ; un pirate de PISTIS ne peut pas fabriquer d'enregistrement valable ;
//   - pas de dépôt manuel de document (écarté par JFD le 04/11) : seuls les outils émetteurs enregistrent ;
//   - registre conservé dix ans (aucune purge n'est codée).
//
// Points d'entrée (une seule fonction, plafond de fonctions du plan gratuit) :
//   GET  /api/pistis?n=NUMERO                          → vérification par le numéro (QR) : etat vert | orange | inconnu
//   POST /api/pistis {action:"comparer", n, empreinte}  → vérification d'un PDF déposé (empreinte SHA-256 calculée dans
//                                                        le navigateur, le fichier ne quitte pas le poste) : vert | orange | rouge
//   POST /api/pistis {action:"enregistrer", emetteur, numero, empreinte, genere_le, site?, type?, signature}
//   POST /api/pistis {action:"modifie", emetteur, site, le, signature}
//   GET  /api/pistis?etat=1                             → état du service (base, clés connues), sans aucune donnée
//
// Message signé (Ed25519, signature en base64) :
//   enregistrer : "pistis|1|enregistrer|<emetteur>|<numero>|<empreinte>|<genere_le>|<site>|<type>"
//   modifie     : "pistis|1|modifie|<emetteur>|<site>|<le>"
// PISTIS_CLES = {"argos":"<clé publique Ed25519, format SPKI DER, en base64>", …}
import { neon } from '@neondatabase/serverless';
import crypto from 'node:crypto';

const HEX64 = /^[0-9a-f]{64}$/;
const EMETTEUR = /^[a-z][a-z0-9-]{1,30}$/;
const SITE = /^[A-Za-z0-9_-]{6,80}$/;          // identifiant ANONYME du site (jamais un nom ni une adresse)
const MAX_PAR_MINUTE = 10, BLOCAGE_MIN = 15;

let _sql = null, _tables = false;
function base() {
  if (!process.env.DATABASE_URL) { const e = new Error('base non branchée'); e.code = 'SANS_BASE'; throw e; }
  _sql ??= neon(process.env.DATABASE_URL);
  return _sql;
}
async function tables(sql) {
  if (_tables) return;
  await sql`CREATE TABLE IF NOT EXISTS pistis_document (
    numero text PRIMARY KEY, emetteur text NOT NULL, type text, empreinte text NOT NULL,
    genere_le timestamptz NOT NULL, site text, signature text NOT NULL, enregistre_le timestamptz NOT NULL DEFAULT now())`;
  await sql`CREATE INDEX IF NOT EXISTS pistis_document_site ON pistis_document (emetteur, site, genere_le)`;
  await sql`CREATE TABLE IF NOT EXISTS pistis_site (
    emetteur text NOT NULL, site text NOT NULL, modifie_le timestamptz NOT NULL, signature text NOT NULL,
    recu_le timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (emetteur, site))`;
  await sql`CREATE TABLE IF NOT EXISTS pistis_essai (
    ip text NOT NULL, minute bigint NOT NULL, n integer NOT NULL DEFAULT 0, PRIMARY KEY (ip, minute))`;
  await sql`CREATE TABLE IF NOT EXISTS pistis_blocage (ip text PRIMARY KEY, jusqua timestamptz NOT NULL)`;
  // alertes à JFD : consignées ici ; l'envoi (courriel ou autre canal) reste à brancher, aucun canal n'étant arrêté
  await sql`CREATE TABLE IF NOT EXISTS pistis_alerte (
    id bigserial PRIMARY KEY, le timestamptz NOT NULL DEFAULT now(), nature text NOT NULL, detail jsonb NOT NULL DEFAULT '{}'::jsonb, vue boolean NOT NULL DEFAULT false)`;
  _tables = true;
}

// ---------- clés publiques des outils émetteurs ----------
function cles() {
  let brut = {};
  try { brut = JSON.parse(process.env.PISTIS_CLES || '{}'); } catch { brut = {}; }
  const out = {};
  for (const [k, v] of Object.entries(brut)) {
    try { out[k] = crypto.createPublicKey({ key: Buffer.from(String(v), 'base64'), format: 'der', type: 'spki' }); } catch { /* clé illisible : ignorée */ }
  }
  return out;
}
function signatureValable(emetteur, message, signature) {
  const cle = cles()[emetteur]; if (!cle || !signature) return false;
  try { return crypto.verify(null, Buffer.from(message, 'utf8'), cle, Buffer.from(String(signature), 'base64')); } catch { return false; }
}

// ---------- limite de vérifications ----------
const ipDe = (req) => String(req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.socket?.remoteAddress || '?').split(',')[0].trim().slice(0, 64);
async function controleCadence(sql, req) {
  const ip = ipDe(req);
  const b = await sql`SELECT jusqua FROM pistis_blocage WHERE ip = ${ip} AND jusqua > now()`;
  if (b.length) return { bloque: true, jusqua: b[0].jusqua };
  const minute = Math.floor(Date.now() / 60000);
  const r = await sql`INSERT INTO pistis_essai (ip, minute, n) VALUES (${ip}, ${minute}, 1)
    ON CONFLICT (ip, minute) DO UPDATE SET n = pistis_essai.n + 1 RETURNING n`;
  if (r[0].n > MAX_PAR_MINUTE) {
    const fin = new Date(Date.now() + BLOCAGE_MIN * 60000);
    await sql`INSERT INTO pistis_blocage (ip, jusqua) VALUES (${ip}, ${fin.toISOString()}) ON CONFLICT (ip) DO UPDATE SET jusqua = EXCLUDED.jusqua`;
    await sql`INSERT INTO pistis_alerte (nature, detail) VALUES ('blocage', ${JSON.stringify({ ip, essais: r[0].n, jusqua: fin.toISOString() })}::jsonb)`;
    return { bloque: true, jusqua: fin };
  }
  // ménage léger des compteurs de plus d'une heure (pas des documents)
  if (Math.random() < 0.02) await sql`DELETE FROM pistis_essai WHERE minute < ${minute - 60}`;
  return { bloque: false };
}

// ---------- état d'un document ----------
async function etatDocument(sql, numero) {
  const d = await sql`SELECT numero, emetteur, empreinte, genere_le, site FROM pistis_document WHERE numero = ${numero}`;
  if (!d.length) return null;
  const doc = d[0];
  let orange = false;
  if (doc.site) {
    const s = await sql`SELECT modifie_le FROM pistis_site WHERE emetteur = ${doc.emetteur} AND site = ${doc.site}`;
    if (s.length && new Date(s[0].modifie_le) > new Date(doc.genere_le)) orange = true;
    if (!orange) {
      const plus = await sql`SELECT 1 FROM pistis_document WHERE emetteur = ${doc.emetteur} AND site = ${doc.site} AND genere_le > ${doc.genere_le} LIMIT 1`;
      if (plus.length) orange = true;
    }
  }
  return { doc, orange };
}
const minimal = (doc) => ({ numero: doc.numero, genere_le: new Date(doc.genere_le).toISOString() });

function lireCorps(req) {
  let c = req.body;
  if (typeof c === 'string') { try { c = JSON.parse(c); } catch { c = {}; } }
  return c && typeof c === 'object' ? c : {};
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  let sql;
  try { sql = base(); await tables(sql); }
  catch (e) { return res.status(503).json({ erreur: 'Service de vérification momentanément indisponible.' }); }

  try {
    if (req.method === 'GET' && req.query?.etat != null) {
      return res.status(200).json({ service: 'PISTIS', base: true, emetteurs: Object.keys(cles()) });
    }

    // ---------- vérification par le numéro ----------
    if (req.method === 'GET') {
      const n = String(req.query?.n || '').trim().toLowerCase();
      const c = await controleCadence(sql, req);
      if (c.bloque) return res.status(429).json({ erreur: 'Trop de vérifications depuis cette connexion. Réessayez dans un quart d’heure.' });
      if (!HEX64.test(n)) return res.status(200).json({ etat: 'inconnu' });
      const e = await etatDocument(sql, n);
      if (!e) return res.status(200).json({ etat: 'inconnu' });
      return res.status(200).json({ etat: e.orange ? 'orange' : 'vert', ...minimal(e.doc) });
    }

    if (req.method !== 'POST') return res.status(405).json({ erreur: 'Méthode non admise' });
    const c = lireCorps(req), action = String(c.action || '');

    // ---------- vérification d'un PDF déposé (empreinte seule) ----------
    if (action === 'comparer') {
      const cad = await controleCadence(sql, req);
      if (cad.bloque) return res.status(429).json({ erreur: 'Trop de vérifications depuis cette connexion. Réessayez dans un quart d’heure.' });
      const n = String(c.n || '').trim().toLowerCase(), emp = String(c.empreinte || '').trim().toLowerCase();
      if (!HEX64.test(emp)) return res.status(400).json({ erreur: 'Empreinte illisible' });
      if (HEX64.test(n)) {
        const e = await etatDocument(sql, n);
        if (!e) return res.status(200).json({ etat: 'inconnu' });
        if (e.doc.empreinte !== emp) return res.status(200).json({ etat: 'rouge', ...minimal(e.doc) });
        return res.status(200).json({ etat: e.orange ? 'orange' : 'vert', ...minimal(e.doc) });
      }
      // sans numéro : recherche par l'empreinte seule (fichier déposé sans QR lisible)
      const d = await sql`SELECT numero FROM pistis_document WHERE empreinte = ${emp} LIMIT 1`;
      if (!d.length) return res.status(200).json({ etat: 'rouge' });
      const e = await etatDocument(sql, d[0].numero);
      return res.status(200).json({ etat: e.orange ? 'orange' : 'vert', ...minimal(e.doc) });
    }

    // ---------- enregistrement par un outil émetteur ----------
    if (action === 'enregistrer') {
      const emetteur = String(c.emetteur || ''), numero = String(c.numero || '').toLowerCase(), empreinte = String(c.empreinte || '').toLowerCase();
      const genere_le = String(c.genere_le || ''), site = c.site == null ? '' : String(c.site), type = c.type == null ? '' : String(c.type).slice(0, 40);
      if (!EMETTEUR.test(emetteur) || !HEX64.test(numero) || !HEX64.test(empreinte) || isNaN(Date.parse(genere_le)) || (site && !SITE.test(site)))
        return res.status(400).json({ erreur: 'Enregistrement incomplet ou mal formé' });
      const message = ['pistis', '1', 'enregistrer', emetteur, numero, empreinte, genere_le, site, type].join('|');
      if (!signatureValable(emetteur, message, c.signature)) {
        await sql`INSERT INTO pistis_alerte (nature, detail) VALUES ('signature refusée', ${JSON.stringify({ emetteur, numero, ip: ipDe(req) })}::jsonb)`;
        return res.status(403).json({ erreur: 'Signature refusée' });
      }
      const deja = await sql`SELECT empreinte FROM pistis_document WHERE numero = ${numero}`;
      if (deja.length) {
        // renvoi d'un même document (nouvelle tentative) : sans effet ; un numéro réutilisé pour un autre contenu est refusé
        if (deja[0].empreinte === empreinte) return res.status(200).json({ ok: true, deja: true });
        return res.status(409).json({ erreur: 'Numéro déjà attribué à un autre document' });
      }
      await sql`INSERT INTO pistis_document (numero, emetteur, type, empreinte, genere_le, site, signature)
        VALUES (${numero}, ${emetteur}, ${type || null}, ${empreinte}, ${new Date(genere_le).toISOString()}, ${site || null}, ${String(c.signature)})`;
      return res.status(200).json({ ok: true });
    }

    // ---------- signal « site modifié » (voyant orange) ----------
    if (action === 'modifie') {
      const emetteur = String(c.emetteur || ''), site = String(c.site || ''), le = String(c.le || '');
      if (!EMETTEUR.test(emetteur) || !SITE.test(site) || isNaN(Date.parse(le))) return res.status(400).json({ erreur: 'Signal mal formé' });
      if (!signatureValable(emetteur, ['pistis', '1', 'modifie', emetteur, site, le].join('|'), c.signature)) {
        await sql`INSERT INTO pistis_alerte (nature, detail) VALUES ('signature refusée', ${JSON.stringify({ emetteur, site, ip: ipDe(req) })}::jsonb)`;
        return res.status(403).json({ erreur: 'Signature refusée' });
      }
      const iso = new Date(le).toISOString();
      await sql`INSERT INTO pistis_site (emetteur, site, modifie_le, signature) VALUES (${emetteur}, ${site}, ${iso}, ${String(c.signature)})
        ON CONFLICT (emetteur, site) DO UPDATE SET modifie_le = GREATEST(pistis_site.modifie_le, EXCLUDED.modifie_le),
          signature = CASE WHEN EXCLUDED.modifie_le > pistis_site.modifie_le THEN EXCLUDED.signature ELSE pistis_site.signature END, recu_le = now()`;
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ erreur: 'Action inconnue' });
  } catch (e) {
    return res.status(500).json({ erreur: 'Vérification impossible pour l’instant.' });
  }
}
