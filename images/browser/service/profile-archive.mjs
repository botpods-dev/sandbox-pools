// Browser profile archive: pack, validate and
// extract the one Chromium profile directory. ALL archive parsing and
// extraction goes through the maintained `tar` npm package (pinned in
// package.json); validation rides its supported onentry/filter hooks - there
// is no hand-rolled tar parser anywhere in this service.
//
// Safety bounds (operational, typed failures - never silent truncation):
// - compressed size: enforced by the HTTP layer (BROWSER_PROFILE_MAX_BYTES);
// - unpacked size and member count: enforced here against archive bombs;
// - every member path is normalized and must stay inside the extract root;
//   absolute paths, ".." escapes and link targets pointing outside are
//   rejected. Regular files, directories and in-root symlinks only (Chromium
//   profiles legitimately contain Singleton* symlinks).

import { create as tarCreate, list as tarList, extract as tarExtract } from "tar";
import { posix as pathPosix } from "node:path";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export class ArchiveError extends Error {}

/** Only web URLs are stored and reopened as tabs; chrome:, file: etc. never. */
export function isWebUrl(url) {
  return /^https?:\/\//i.test(url);
}

/** True when a normalized relative member path stays inside the extract root. */
function safeMemberPath(p) {
  if (typeof p !== "string" || p.length === 0 || p.includes("\0")) return false;
  if (pathPosix.isAbsolute(p) || p.startsWith("/") || /^[a-zA-Z]:/.test(p)) return false;
  const normalized = pathPosix.normalize(p);
  return normalized !== ".." && !normalized.startsWith("../") && !pathPosix.isAbsolute(normalized);
}

/** True when a symlink target, resolved from the member's directory, stays in-root. */
function safeLinkTarget(memberPath, linkpath) {
  if (typeof linkpath !== "string" || linkpath.length === 0 || linkpath.includes("\0")) return false;
  if (pathPosix.isAbsolute(linkpath) || linkpath.startsWith("/") || /^[a-zA-Z]:/.test(linkpath)) return false;
  const resolved = pathPosix.normalize(pathPosix.join(pathPosix.dirname(memberPath), linkpath));
  return resolved !== ".." && !resolved.startsWith("../");
}

/** Stream a gzipped tar of the profile directory (system-maintained packer).
 *  Stale Chromium Singleton* lock symlinks (hostname-pid of the OLD container)
 *  are never packed: a restored profile must not look in-use on another host. */
export function createProfileArchive(profileDir) {
  return tarCreate(
    { gzip: true, portable: true, cwd: profileDir, follow: false, filter: (p) => !/^\.\/Singleton[^/]*$/.test(p) },
    ["."],
  );
}

/**
 * Validate and extract a compressed bundle into a FRESH sibling directory of
 * destDir, then atomically swap it into place. Any invalid member aborts the
 * whole extract and the partial directory is discarded - a rejected bundle
 * never leaves half a profile behind. The previous profile is only removed
 * after the new one is fully in place.
 */
export async function restoreProfileArchive(archiveBuffer, destDir, { maxUnpackedBytes, maxMembers } = {}) {
  const maxBytes = maxUnpackedBytes ?? 4 * 48 * 1024 * 1024;
  const maxCount = maxMembers ?? 50_000;
  const parent = path.dirname(destDir);
  const base = path.basename(destDir);
  const tmpArchive = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "profile-bundle-")), "bundle.tgz");
  fs.writeFileSync(tmpArchive, archiveBuffer);
  // Pass 1: validate EVERY member through the library's list hook (fixed temp
  // file, so no time-of-check gap before the extract pass).
  let unpacked = 0;
  let members = 0;
  let violation = null;
  const check = (entry) => {
    if (violation) return;
    const p = entry.path;
    members += 1;
    if (members > maxCount) { violation = new ArchiveError("profile_too_many_members"); return; }
    if (!safeMemberPath(p)) { violation = new ArchiveError("profile_unsafe_member"); return; }
    const type = entry.type;
    if (type === "File") {
      unpacked += entry.size ?? 0;
      if (unpacked > maxBytes) { violation = new ArchiveError("profile_unpacked_oversized"); return; }
    } else if (type === "Directory") {
      // allowed
    } else if (type === "SymbolicLink") {
      if (!safeLinkTarget(p, entry.linkpath)) violation = new ArchiveError("profile_unsafe_member");
    } else {
      // Hardlinks, devices, FIFOs and anything else never enter the profile.
      violation = new ArchiveError("profile_unsafe_member");
    }
  };
  try {
    await tarList({ file: tmpArchive, onentry: check });
  } catch {
    fs.rmSync(path.dirname(tmpArchive), { recursive: true, force: true });
    throw new ArchiveError("profile_archive_invalid");
  }
  if (violation) {
    fs.rmSync(path.dirname(tmpArchive), { recursive: true, force: true });
    throw violation;
  }
  // Pass 2: extract the validated archive into a FRESH sibling directory.
  const fresh = fs.mkdtempSync(path.join(parent, `.${base}.new-`));
  try {
    await tarExtract({ file: tmpArchive, cwd: fresh, strict: true });
  } catch (error) {
    fs.rmSync(fresh, { recursive: true, force: true });
    fs.rmSync(path.dirname(tmpArchive), { recursive: true, force: true });
    if (error instanceof ArchiveError) throw error;
    throw new ArchiveError("profile_archive_invalid");
  }
  fs.rmSync(path.dirname(tmpArchive), { recursive: true, force: true });
  const previous = fs.mkdtempSync(path.join(parent, `.${base}.old-`));
  fs.rmdirSync(previous); // rename target must not exist; the mkdtemp name is just a unique reservation
  let hadPrevious = false;
  try {
    fs.renameSync(destDir, previous);
    hadPrevious = true;
  } catch {
    // No previous profile: fresh install.
  }
  try {
    fs.renameSync(fresh, destDir);
  } catch (error) {
    if (hadPrevious) fs.renameSync(previous, destDir); // never lose the old profile to a swap failure
    throw error;
  }
  if (hadPrevious) fs.rmSync(previous, { recursive: true, force: true });
  // Defense in depth for bundles packed before the packer excluded them:
  // stale Singleton* lock symlinks (old container hostname-pid) must never
  // survive into the next launch.
  for (const name of ["SingletonLock", "SingletonCookie", "SingletonSocket"]) {
    fs.rmSync(path.join(destDir, name), { force: true });
  }
}
