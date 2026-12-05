'use strict';

/* Source lint for a report's proof media (T-0721 P4e; the inline clip is the default video form from P4f): the video figures and before/after pairs
   that _includes/video-figure.html and _includes/figure-pair.html build, and, for a vulnerability
   research report, its plain screenshot figures. The rules are written once, in
   .claude/skills/report-screenshot-placement/SKILL.md ("Proof media for a vulnerability research
   report"); this is the part of them a script can read from the markdown and the asset files.

   What it reads: the include tags and their parameters; for a vulnerability research report
   (the first block opens on **Advisory:**) every <figure> block with an <img>; any raw <video>,
   <source>, <iframe> or <embed> (a video must come through the include, which is what carries
   the poster, the controls, the muted and no-autoplay attributes and the text alternative).
   What it reads from disk, when given the folders: each referenced file's presence, its size,
   its magic bytes (a renamed file fails), a PNG's pixel size.

   What it cannot read, and says so (counts.notRead): the duration, codec and audio track of a
   video (that needs ffprobe: read only when it is on the PATH, else counted as not read; a file
   ffprobe is installed for and cannot parse is a PROBLEM, a corrupt file never passes), and what a
   frame shows (the lab-marker and request-body rules are a human review of the pixels; see the
   skill). A PNG's and a WebP's pixel size are read from the file header (P5d-B: the WebP size was
   once left unread).

   Result: { status: PASS | FAIL | NOT CHECKED, problems: [...], warnings: [...], counts: {...},
   notes: [...] }. FAIL when there is any problem; NOT CHECKED when there is none but a check that
   applies was not performed (anything in counts.notRead: no asset folder, a file not found while no
   folder was named, no ffprobe); PASS only when every check that applies ran. A report with no media
   at all is PASS with counts.media = 0 (the CLI prints that denominator; it is never a clean bill
   for media that were not there to read). */

var fs = require('node:fs');
var path = require('node:path');
var childProcess = require('node:child_process');

/* The limits, with the measurement each rests on (corpus read 2026-11-27: 273 report images outside
   assets/images/cards, median 54 KB, 90th percentile 132 KB, 99th 190 KB, largest 571 KB (a JPG);
   the heaviest report folder holds 1.8 MB of images in all, the median 0.43 MB). No video exists on
   the site yet, so the video limits come from the folder sizes, not from a measured clip. */
var LIMITS = {
  imageWarnBytes: 200 * 1024,        // the 99th percentile of what the site carries (190 KB), rounded up
  imageFailBytes: 600 * 1024,        // just above the largest image on the site (571 KB): nothing larger is allowed to arrive
  videoWarnBytes: 1536 * 1024,       // a clip heavier than this outweighs the 90th-percentile report's whole image folder (1.1 MB) by half
  videoFailBytes: 3 * 1024 * 1024,   // above the heaviest whole report folder (1.8 MB) and then some
  posterFailBytes: 600 * 1024,
  videoWarnSeconds: 30, videoFailSeconds: 60,
  /* The inline clip, the default video form (P4f). Joseph's decision (2026-11-27): 5 to 15 s, one clip per step. The byte limits keep the rate of the full-player target (1.5 MB for
     30 s, 51 KB a second) at the top of the clip range: 15 s at that rate is 768 KB. The fail limit is the full-player target itself (1.5 MB), under the heaviest whole report folder on
     the site (1.8 MB), so one clip alone never outweighs a report. The length fail limit (20 s) is a third over the 15 s rule: past it the clip is a demo and takes the player form with
     its reason. The per-report total is a warning only, at 4 MB (about twice that heaviest folder): a clip is fetched when it comes into view, so a reader pays for the clips they scroll
     past, not for every clip in the report. None of these is a measured real clip; there is none yet (P6b). */
  clipWarnBytes: 768 * 1024, clipFailBytes: 1536 * 1024, clipMinSeconds: 5, clipWarnSeconds: 15, clipFailSeconds: 20, reportClipWarnBytes: 4 * 1024 * 1024,
  playerWhyMinWords: 6,
  screenshotMinWidth: 800, screenshotMaxWidth: 1600,   // the skill's table: "at least 800 px wide, 1600 px at most as saved"; it states no width for a poster
  videoMaxWidth: 1920, imageMinAltWords: 10, captionMinWords: 8, textMinWords: 15
};

var VIDEO_PARAMS = ['slug', 'src', 'poster', 'width', 'height', 'n', 'caption', 'text'];   // player and player_why are optional; seconds too
var PAIR_PARAMS = ['slug', 'n', 'before', 'after', 'before_alt', 'after_alt', 'before_label', 'after_label', 'caption'];
var IMAGE_EXT = /\.(png|webp)$/i;

function words(s) { return String(s || '').replace(/&[a-z]+;/gi, ' ').split(/\s+/).filter(function (w) { return /[A-Za-z0-9]/.test(w); }).length; }

function frontMatterAndBody(md) {
  var m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(md);
  return m ? { fm: m[1], body: m[2] } : { fm: '', body: md };
}
function slugOf(fm) {
  var m = /^permalink:\s*["']?\/reports\/([^"'\s/]+)\/?["']?\s*$/m.exec(fm);
  return m ? m[1] : null;
}
function lineOf(text, index) { return text.slice(0, index).split('\n').length; }

/* The parameters of one include tag: key="value", key='value' or key=bareword. A bare word is a
   Liquid variable or a number; only digits, true and false are accepted as a value (a variable would be read at
   build time and cannot be linted here, so it is a problem of its own). */
function parseParams(src) {
  var out = {}, bad = [], re = /([a-z_]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'%]+))/g, m;
  while ((m = re.exec(src))) {
    if (m[4] !== undefined && !/^(?:\d+|true|false)$/.test(m[4])) bad.push(m[1] + '=' + m[4]);
    out[m[1]] = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4];
  }
  return { params: out, variables: bad };
}

function magicOk(file, ext) {
  var fd, buf = Buffer.alloc(16);
  try { fd = fs.openSync(file, 'r'); fs.readSync(fd, buf, 0, 16, 0); } catch (e) { return { ok: false, why: 'cannot be read: ' + e.message }; } finally { if (fd !== undefined) try { fs.closeSync(fd); } catch (e) { /* closed */ } }
  ext = ext.toLowerCase();
  if (ext === '.png') return { ok: buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), why: 'is not a PNG (signature)' };
  if (ext === '.webp') return { ok: buf.slice(0, 4).toString('latin1') === 'RIFF' && buf.slice(8, 12).toString('latin1') === 'WEBP', why: 'is not a WebP (RIFF/WEBP)' };
  if (ext === '.mp4') return { ok: buf.slice(4, 8).toString('latin1') === 'ftyp', why: 'is not an MP4 (ftyp box)' };
  if (ext === '.webm') return { ok: buf.slice(0, 4).equals(Buffer.from([0x1a, 0x45, 0xdf, 0xa3])), why: 'is not a WebM (EBML header)' };
  return { ok: false, why: 'has an extension this check does not accept' };
}
function pngSize(file) {
  var buf = Buffer.alloc(24);
  try { var fd = fs.openSync(file, 'r'); fs.readSync(fd, buf, 0, 24, 0); fs.closeSync(fd); } catch (e) { return null; }
  return { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) };
}
/* A WebP's pixel size from its header: VP8 (lossy), VP8L (lossless) or VP8X (extended). null when the header is not one of those. */
function webpSize(file) {
  var buf = Buffer.alloc(32), n = 0;
  try { var fd = fs.openSync(file, 'r'); n = fs.readSync(fd, buf, 0, 32, 0); fs.closeSync(fd); } catch (e) { return null; }
  if (n < 30) return null;
  var fmt = buf.slice(12, 16).toString('latin1');
  if (fmt === 'VP8 ' && buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a) return { w: buf.readUInt16LE(26) & 0x3fff, h: buf.readUInt16LE(28) & 0x3fff };
  if (fmt === 'VP8L' && buf[20] === 0x2f) { var b = buf.readUInt32LE(21); return { w: (b & 0x3fff) + 1, h: ((b >>> 14) & 0x3fff) + 1 }; }
  if (fmt === 'VP8X') return { w: (buf[24] | (buf[25] << 8) | (buf[26] << 16)) + 1, h: (buf[27] | (buf[28] << 8) | (buf[29] << 16)) + 1 };
  return null;
}
/* ffprobe: { state: 'absent' } when it is not installed, { state: 'failed' } when it is installed and could not read the file (a corrupt
   file), { state: 'ok', data } otherwise. opts.ffprobe replaces it (a test's stub); the default is cached for the process. */
var FFPROBE = undefined;
function ffprobe(file) {
  if (FFPROBE === undefined) { var r = childProcess.spawnSync('ffprobe', ['-version'], { encoding: 'utf8' }); FFPROBE = !r.error && r.status === 0; }
  if (!FFPROBE) return { state: 'absent' };
  var p = childProcess.spawnSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration:stream=codec_type,codec_name,width,height', '-of', 'json', file], { encoding: 'utf8' });
  if (p.status !== 0) return { state: 'failed' };
  try { return { state: 'ok', data: JSON.parse(p.stdout) }; } catch (e) { return { state: 'failed' }; }
}

/* md: the report markdown. opts.assetDirs: folders to look for /assets/images/<slug>/<file> in, each laid out
   as the site lays its assets (<dir>/assets/images/<slug>/<file>); with none, files are not read and that is
   counted. opts.fallbackDirs: folders looked in after those (the CLI passes the checkout); a file found in none of them is a problem when
   assetDirs was given and NOT read otherwise (nothing said where the files are). opts.slug overrides the permalink. opts.ffprobe: a
   replacement for the ffprobe call, for a test. */
function check(md, opts) {
  opts = opts || {};
  var problems = [], warnings = [], notes = [];
  var counts = { videos: 0, clips: 0, players: 0, pairs: 0, screenshots: 0, media: 0, files: 0, bytes: 0, clipBytes: 0, notRead: [] };
  var parts = frontMatterAndBody(String(md));
  var body = parts.body;
  var slug = opts.slug || slugOf(parts.fm);
  var vulnKind = /^\*\*Advisory:\*\*/m.test(body);
  var named = (opts.assetDirs || []).map(function (d) { return path.resolve(d); });
  var dirs = named.concat((opts.fallbackDirs || []).map(function (d) { return path.resolve(d); }));
  var probe = opts.ffprobe || ffprobe;
  var seenN = Object.create(null);

  function claimN(n, where) {
    if (!/^\d+$/.test(String(n))) { problems.push(where + ': figure number ' + JSON.stringify(n) + ' is not a whole number'); return; }
    if (seenN[n]) problems.push(where + ': Figure ' + n + ' is numbered twice (first at ' + seenN[n] + ')');
    else seenN[n] = where;
  }
  function find(file) {
    for (var i = 0; i < dirs.length; i++) { var f = path.join(dirs[i], 'assets', 'images', slug || '', file); if (slug && fs.existsSync(f) && fs.statSync(f).isFile()) return f; }
    return null;
  }
  function readFile(where, file, kind) { // kind: 'image' | 'poster' | 'video' (a full player's file) | 'clip'
    var ext = path.extname(file), isVid = kind === 'video' || kind === 'clip';
    var okExt = isVid ? /\.(mp4|webm)$/i.test(file) : IMAGE_EXT.test(file);
    if (!okExt) { problems.push(where + ': ' + file + (/\.gif$/i.test(file) ? ' is a GIF: not accepted, a clip is MP4 or WebM (a GIF is five to ten times the size and draws text worse)' : ' is not an accepted ' + (isVid ? 'video (MP4 or WebM)' : 'image (PNG or WebP)') + ' file name')); return null; }
    if (!dirs.length) { counts.notRead.push(file + ' (no asset folder given)'); return null; }
    var f = find(file);
    if (!f && !named.length) { counts.notRead.push(file + ' (not in the checkout and no asset folder given)'); return null; }
    if (!f) { problems.push(where + ': ' + file + ' is not in ' + dirs.map(function (d) { return path.join(d, 'assets', 'images', slug || '?'); }).join(' or ')); return null; }
    var size = fs.statSync(f).size, mg = magicOk(f, ext);
    counts.files++; counts.bytes += size;
    if (!mg.ok) { problems.push(where + ': ' + file + ' ' + mg.why); return null; }
    var warnAt = kind === 'clip' ? LIMITS.clipWarnBytes : kind === 'video' ? LIMITS.videoWarnBytes : LIMITS.imageWarnBytes;
    var failAt = kind === 'clip' ? LIMITS.clipFailBytes : kind === 'video' ? LIMITS.videoFailBytes : kind === 'poster' ? LIMITS.posterFailBytes : LIMITS.imageFailBytes;
    if (size > failAt) problems.push(where + ': ' + file + ' is ' + Math.round(size / 1024) + ' KB, over the ' + Math.round(failAt / 1024) + ' KB limit');
    else if (size > warnAt) warnings.push(where + ': ' + file + ' is ' + Math.round(size / 1024) + ' KB, over the ' + Math.round(warnAt / 1024) + ' KB target');
    if (!isVid) {
      var d = /\.png$/i.test(file) ? pngSize(f) : webpSize(f);
      if (!d) counts.notRead.push(file + ' (pixel size: the ' + (/\.png$/i.test(file) ? 'PNG' : 'WebP') + ' header could not be read)');
      else if (kind === 'poster') { if (d.w < 400) warnings.push(where + ': ' + file + ' is only ' + d.w + ' px wide; text in it will not be legible'); }   // the skill states no poster width
      else if (d.w < LIMITS.screenshotMinWidth || d.w > LIMITS.screenshotMaxWidth) problems.push(where + ': ' + file + ' is ' + d.w + ' px wide as saved; a screenshot is ' + LIMITS.screenshotMinWidth + ' to ' + LIMITS.screenshotMaxWidth + ' px wide');
    }
    return f;
  }

  /* raw video markup: never allowed in a report */
  var rawRe = /<\s*(video|source|iframe|embed|object)\b/gi, rm;
  while ((rm = rawRe.exec(body))) problems.push('line ' + lineOf(body, rm.index) + ': a raw <' + rm[1].toLowerCase() + '> tag. A video comes through the video-figure include, which carries the poster, controls, muted, no autoplay and the text alternative');

  /* the include tags */
  var incRe = /\{%-?\s*include\s+(video-figure|figure-pair)\.html\s+([\s\S]*?)-?%\}/g, im;
  while ((im = incRe.exec(body))) {
    var kind = im[1], where = kind + ' at line ' + lineOf(body, im.index), pp = parseParams(im[2]), P = pp.params;
    counts.media++;
    pp.variables.forEach(function (v) { problems.push(where + ': ' + v + ' is a Liquid variable; media parameters are written out so they can be checked'); });
    var need = kind === 'video-figure' ? VIDEO_PARAMS : PAIR_PARAMS;
    var missing = need.filter(function (k) { return !P[k] || !String(P[k]).trim(); });
    if (missing.length) { problems.push(where + ': missing ' + missing.join(', ')); }
    if (P.n) claimN(P.n, where);
    if (!slug) problems.push(where + ': the report has no permalink, so its asset folder is unknown');
    else if (P.slug && P.slug !== slug) problems.push(where + ': slug ' + P.slug + ' is not this report\'s (' + slug + ')');
    if (P.caption && words(P.caption) < LIMITS.captionMinWords) problems.push(where + ': the caption is ' + words(P.caption) + ' words; say what it shows and why it matters (at least ' + LIMITS.captionMinWords + ')');
    if (kind === 'video-figure') {
      counts.videos++;
      /* the form: an inline clip unless player="true"; a full player is the exception and carries its reason (player_why), which is not printed */
      var isPlayer = P.player === 'true';
      if (P.player !== undefined && P.player !== 'true' && P.player !== 'false') problems.push(where + ': player is ' + JSON.stringify(P.player) + '; the only value is "true" (the full player), and the default is the inline clip');
      if (isPlayer) {
        counts.players++;
        if (words(P.player_why) < LIMITS.playerWhyMinWords) problems.push(where + ': a full player needs player_why, the reason this demo cannot be cut into 5 to 15 second step clips (at least ' + LIMITS.playerWhyMinWords + ' words; it is not printed, it is the report\'s media record)');
      } else {
        counts.clips++;
        if (P.player_why) warnings.push(where + ': player_why is set but this is an inline clip (player="true" is what makes a full player)');
      }
      var fileKind = isPlayer ? 'video' : 'clip';
      if (P.text && words(P.text) < LIMITS.textMinWords) problems.push(where + ': the text alternative is ' + words(P.text) + ' words; describe what happens in the clip in order (at least ' + LIMITS.textMinWords + ')');
      if (P.text && P.caption && P.text.trim() === P.caption.trim()) problems.push(where + ': the text alternative repeats the caption; it describes the clip, the caption says why it matters');
      ['width', 'height'].forEach(function (k) { if (P[k] && !/^\d+$/.test(P[k])) problems.push(where + ': ' + k + ' ' + JSON.stringify(P[k]) + ' is not a whole number of pixels'); });
      if (/^\d+$/.test(P.width || '') && +P.width > LIMITS.videoMaxWidth) problems.push(where + ': width ' + P.width + ' is over ' + LIMITS.videoMaxWidth + ' px');
      if (P.src && !/\.mp4$/i.test(P.src)) problems.push(where + ': src ' + P.src + (/\.gif$/i.test(P.src) ? ' is a GIF: not accepted, a clip is MP4 or WebM (a GIF is five to ten times the size and draws text worse)' : ' is not an MP4'));
      if (P.webm && !/\.webm$/i.test(P.webm)) problems.push(where + ': webm ' + P.webm + (/\.gif$/i.test(P.webm) ? ' is a GIF: not accepted' : ' is not a WebM'));
      if (P.seconds && !/^\d+$/.test(P.seconds)) problems.push(where + ': seconds ' + JSON.stringify(P.seconds) + ' is not a whole number');
      else if (P.seconds && !isPlayer) {
        if (+P.seconds > LIMITS.clipFailSeconds) problems.push(where + ': seconds says ' + P.seconds + ', over ' + LIMITS.clipFailSeconds + ' s: an inline clip is 5 to 15 s. Cut the demo into step clips, or, only if it cannot be cut, use player="true" with player_why');
        else if (+P.seconds > LIMITS.clipWarnSeconds) warnings.push(where + ': seconds says ' + P.seconds + ', over the 15 s an inline clip should run');
        else if (+P.seconds < LIMITS.clipMinSeconds) warnings.push(where + ': seconds says ' + P.seconds + ', under the 5 s of a clip; a screenshot may show it as well');
      }
      var vf = P.src ? readFile(where, P.src, fileKind) : null, wf = P.webm ? readFile(where, P.webm, fileKind) : null;
      if (P.poster) readFile(where, P.poster, 'poster');
      if (!isPlayer) { var sz = Math.max(vf ? fs.statSync(vf).size : 0, wf ? fs.statSync(wf).size : 0); counts.clipBytes += sz; }
      if (vf) {
        var prr = probe(vf), pr = prr && prr.state === 'ok' ? prr.data : null;
        if (prr && prr.state === 'failed') problems.push(where + ': ' + P.src + ' could not be read by ffprobe; a corrupt or truncated file does not pass');
        else if (!pr) counts.notRead.push(P.src + ' (duration, codec and audio track: ffprobe is not installed)');
        else {
          var v = (pr.streams || []).filter(function (s) { return s.codec_type === 'video'; })[0], dur = pr.format && parseFloat(pr.format.duration);
          /* ffprobe answering ok with no parseable duration (no format.duration, or
             "N/A") leaves dur as NaN: every comparison below is then false, no branch
             runs, and the clip's length was checked by nobody while the run read PASS.
             Count it not read (T-0842 R3-02): the honest direction is more NOT CHECKED. */
          if (!(dur > 0)) counts.notRead.push(P.src + ' (duration: ffprobe returned none)');
          if (!v) problems.push(where + ': ' + P.src + ' holds no video stream');
          else {
            if (v.codec_name !== 'h264') problems.push(where + ': ' + P.src + ' is ' + v.codec_name + ', not H.264');
            if (P.width && P.height && (+v.width !== +P.width || +v.height !== +P.height)) problems.push(where + ': ' + P.src + ' is ' + v.width + 'x' + v.height + ' but the figure says ' + P.width + 'x' + P.height);
          }
          if (dur > 0) {
            if (isPlayer) {
              if (dur > LIMITS.videoFailSeconds) problems.push(where + ': ' + P.src + ' runs ' + Math.round(dur) + ' s, over ' + LIMITS.videoFailSeconds + ' s');
              else if (dur > LIMITS.videoWarnSeconds) warnings.push(where + ': ' + P.src + ' runs ' + Math.round(dur) + ' s, over the ' + LIMITS.videoWarnSeconds + ' s target');
            } else {
              if (dur > LIMITS.clipFailSeconds) problems.push(where + ': ' + P.src + ' runs ' + Math.round(dur) + ' s, over ' + LIMITS.clipFailSeconds + ' s: an inline clip is 5 to 15 s. Cut the demo into step clips, or, only if it cannot be cut, use player="true" with player_why');
              else if (dur > LIMITS.clipWarnSeconds + 0.5) warnings.push(where + ': ' + P.src + ' runs ' + Math.round(dur) + ' s, over the ' + LIMITS.clipWarnSeconds + ' s an inline clip should run');
              else if (dur < LIMITS.clipMinSeconds - 0.5) warnings.push(where + ': ' + P.src + ' runs ' + dur.toFixed(1) + ' s, under the ' + LIMITS.clipMinSeconds + ' s of a clip; a screenshot may show it as well');
            }
          }
          if ((pr.streams || []).some(function (s) { return s.codec_type === 'audio'; })) warnings.push(where + ': ' + P.src + ' carries an audio track; a clip plays muted, so the track is dead weight (strip it with -an)');
        }
      }
    } else {
      counts.pairs++;
      ['before_alt', 'after_alt'].forEach(function (k) { if (P[k] && words(P[k]) < LIMITS.imageMinAltWords) problems.push(where + ': ' + k + ' is ' + words(P[k]) + ' words; say what is visible (at least ' + LIMITS.imageMinAltWords + ')'); });
      if (P.before_label && P.after_label && P.before_label.trim().toLowerCase() === P.after_label.trim().toLowerCase()) problems.push(where + ': the two labels are the same, so the pair says nothing about which is which');
      if (P.before && P.after && P.before === P.after) problems.push(where + ': before and after are the same file');
      if (P.before) readFile(where, P.before, 'image');
      if (P.after) readFile(where, P.after, 'image');
    }
  }

  /* plain screenshot figures: the kind's standard; a threat report's existing figures are not held to it */
  var figRe = /<figure\b[^>]*>[\s\S]*?<\/figure>/gi, fm;
  while ((fm = figRe.exec(body))) {
    var block = fm[0], at = lineOf(body, fm.index);
    if (/\bclass="hl-(?:vfig|fpair)\b/.test(block)) continue;
    var img = /<img\b[^>]*>/i.exec(block);
    if (!img) continue;
    if (!vulnKind) continue;
    counts.screenshots++; counts.media++;
    var where2 = 'screenshot figure at line ' + at;
    var altm = /\balt="([^"]*)"/i.exec(img[0]), srcm = /\bsrc="\{\{\s*"([^"]+)"/i.exec(img[0]) || /\bsrc="([^"]*)"/i.exec(img[0]), capm = /<figcaption[^>]*>([\s\S]*?)<\/figcaption>/i.exec(block);
    if (!altm || words(altm[1]) < LIMITS.imageMinAltWords) problems.push(where2 + ': alt text is ' + (altm ? words(altm[1]) : 0) + ' words; say what is visible (at least ' + LIMITS.imageMinAltWords + ')');
    if (!capm) problems.push(where2 + ': no figcaption');
    else {
      var plain = capm[1].replace(/<[^>]*>/g, ' ');
      var nm = /Figure\s+(\d+)\s*:/i.exec(plain);
      if (!nm) problems.push(where2 + ': the caption does not start "Figure N:"'); else claimN(nm[1], where2);
      if (words(plain) < LIMITS.captionMinWords) problems.push(where2 + ': the caption is ' + words(plain) + ' words; say what it shows and why it matters');
    }
    if (srcm) {
      var fn = /\/assets\/images\/([^/"]+)\/([^"]+)$/.exec(srcm[1]);
      if (!fn) problems.push(where2 + ': the image path is not under /assets/images/<slug>/');
      else { if (slug && fn[1] !== slug) problems.push(where2 + ': image folder ' + fn[1] + ' is not this report\'s (' + slug + ')'); readFile(where2, fn[2].trim(), 'image'); }
    }
  }

  if (counts.clipBytes > LIMITS.reportClipWarnBytes) warnings.push('the report\'s inline clips add up to ' + Math.round(counts.clipBytes / 1024) + ' KB, over the ' + Math.round(LIMITS.reportClipWarnBytes / 1024) + ' KB a reader may be asked to fetch if they scroll past every one');
  /* one clip per step, beside the paragraph it proves: two media includes with nothing between them are two clips stacked, not a step each */
  var incs = [], re2 = /\{%-?\s*include\s+(video-figure|figure-pair)\.html\s+[\s\S]*?-?%\}/g, m2;
  while ((m2 = re2.exec(body))) incs.push({ at: m2.index, end: m2.index + m2[0].length, kind: m2[1] });
  for (var ii = 1; ii < incs.length; ii++) {
    if (incs[ii].kind === 'video-figure' && incs[ii - 1].kind === 'video-figure' && !body.slice(incs[ii - 1].end, incs[ii].at).trim()) warnings.push('video-figure at line ' + lineOf(body, incs[ii].at) + ' follows another video-figure with no text between them; one clip per step, each beside the paragraph it proves');
  }
  if (counts.notRead.length) notes.push('not read: ' + counts.notRead.join('; '));
  return { status: problems.length ? 'FAIL' : counts.notRead.length ? 'NOT CHECKED' : 'PASS', problems: problems, warnings: warnings, notes: notes, counts: counts, kind: vulnKind ? 'vulnerability-research' : 'threat', slug: slug };
}

module.exports = { check: check, LIMITS: LIMITS, parseParams: parseParams, words: words };
