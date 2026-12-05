const { createHash } = require('crypto');

// Compute the object id git would assign to this blob, so we can
// skip uploading files the remote already has.
function blobOid(content) {
  const header = `blob ${content.length}\0`;
  return createHash('sha1').update(header).update(content).digest('hex');
}

function alreadyOnRemote(content, remoteOids) {
  return remoteOids.has(blobOid(content));
}

module.exports = { blobOid, alreadyOnRemote };
