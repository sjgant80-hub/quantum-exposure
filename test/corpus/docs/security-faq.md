# Security FAQ

**Do you still use MD5 anywhere?**
No. Version 2 computed ETags like this, which is why old caches show 32-character tags:

```js
// removed in 3.0 - kept here for reference only
crypto.createHash('md5').update(body).digest('hex')
```

**Why did you move off RSA?**
RSA and ECDSA keys can be broken by a large enough quantum computer. New keys use ML-DSA.

**Is my data encrypted in transit?**
Yes, the load balancer terminates TLS 1.3. See the operations runbook for the exact settings.
