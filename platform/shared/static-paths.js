import path from 'node:path';

/**
 * Static assets are public, but temporary files and the shield's persisted
 * metadata must never be reachable through the reference HTTP server.
 */
export function isPrivateStaticFile(root, filePath, shieldDataDirectory) {
  const relative = path.relative(root, filePath);
  if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return true;
  if (relative === 'tmp' || relative.startsWith(`tmp${path.sep}`)) return true;
  const dataRelative = path.relative(shieldDataDirectory, filePath);
  return dataRelative === '' || (
    dataRelative !== '..' &&
    !dataRelative.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(dataRelative)
  );
}
