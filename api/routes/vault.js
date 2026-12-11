'use strict';

const express = require('express');
const crypto = require('crypto');
const cfg = require('../lib/config');
const sessions = require('../lib/sessions');
const { log } = require('../lib/logger');
const { encryptJson, decryptJson } = require('../lib/crypto');
const { pwnedCount } = require('../lib/hibp');
const { isString, ID, strengthScore, checkItem } = require('../lib/validate');

module.exports = function vaultRoutes(db, fetcher) {
  const router = express.Router();
  router.use(sessions.requireSession);

  function addEvent(userId, text) {
    return db.events.insertOne({ _id: crypto.randomUUID(), userId: userId, text: text, at: Date.now() });
  }

  function open(item, key) {
    return decryptJson(key, item.blob);
  }

  function statusOf(item, data, reusedCount) {
    if (item.breachCount > 0) {
      return 'breached';
    }
    if (strengthScore(data.password) < 3) {
      return 'weak';
    }
    if (reusedCount > 1) {
      return 'reused';
    }
    return item.breachCount === 0 ? 'safe' : 'unchecked';
  }

  async function findOwned(req, res) {
    if (!ID.test(req.params.id)) {
      res.status(400).json({ error: 'Bad id' });
      return null;
    }
    const item = await db.items.findOne({ _id: req.params.id, userId: req.session.userId });
    if (!item) {
      res.status(404).json({ error: 'Not found' });
      return null;
    }
    return item;
  }

  // List and search. The server decrypts in memory and filters; nothing readable is stored.
  router.get('/vault', async function (req, res) {
    const q = isString(req.query.q) ? req.query.q.trim().toLowerCase().slice(0, 100) : '';
    const rows = await db.items.find({ userId: req.session.userId }).toArray();
    const decoded = [];
    for (const item of rows) {
      try {
        decoded.push({ item: item, data: open(item, req.session.key) });
      } catch (err) {
        log('error', 'vault_decrypt_failed', { userId: req.session.userId, itemId: item._id });
      }
    }
    const counts = {};
    for (const entry of decoded) {
      counts[entry.data.password] = (counts[entry.data.password] || 0) + 1;
    }
    const list = decoded
      .filter(function (entry) {
        return !q || entry.data.site.toLowerCase().includes(q) || entry.data.username.toLowerCase().includes(q);
      })
      .map(function (entry) {
        return {
          id: entry.item._id,
          site: entry.data.site,
          username: entry.data.username,
          status: statusOf(entry.item, entry.data, counts[entry.data.password])
        };
      })
      .sort(function (a, b) {
        return a.site.localeCompare(b.site);
      });
    res.json({ items: list });
  });

  router.get('/vault/:id', async function (req, res) {
    const item = await findOwned(req, res);
    if (!item) {
      return;
    }
    const data = open(item, req.session.key);
    await addEvent(req.session.userId, 'Viewed password for ' + data.site);
    log('info', 'vault_view', { userId: req.session.userId, itemId: item._id, ip: req.ip });
    res.json({ id: item._id, site: data.site, username: data.username, password: data.password });
  });

  router.post('/vault', async function (req, res) {
    const problem = checkItem(req.body);
    if (problem) {
      return res.status(400).json({ error: problem });
    }
    const now = Date.now();
    const item = {
      _id: crypto.randomUUID(),
      userId: req.session.userId,
      blob: encryptJson(req.session.key, {
        site: req.body.site.trim(),
        username: req.body.username,
        password: req.body.password
      }),
      breachCount: null,
      createdAt: now,
      updatedAt: now
    };
    await db.items.insertOne(item);
    await addEvent(req.session.userId, 'Added ' + req.body.site.trim());
    log('info', 'vault_add', { userId: req.session.userId, itemId: item._id, ip: req.ip });
    res.status(201).json({ id: item._id });
  });

  router.put('/vault/:id', async function (req, res) {
    const item = await findOwned(req, res);
    if (!item) {
      return;
    }
    const problem = checkItem(req.body);
    if (problem) {
      return res.status(400).json({ error: problem });
    }
    const old = open(item, req.session.key);
    const changed = old.password !== req.body.password;
    await db.items.updateOne(
      { _id: item._id, userId: req.session.userId },
      {
        $set: {
          blob: encryptJson(req.session.key, {
            site: req.body.site.trim(),
            username: req.body.username,
            password: req.body.password
          }),
          breachCount: changed ? null : item.breachCount,
          updatedAt: Date.now()
        }
      }
    );
    await addEvent(req.session.userId, 'Updated ' + req.body.site.trim());
    log('info', 'vault_update', { userId: req.session.userId, itemId: item._id, ip: req.ip });
    res.json({ ok: true });
  });

  router.delete('/vault/:id', async function (req, res) {
    const item = await findOwned(req, res);
    if (!item) {
      return;
    }
    const data = open(item, req.session.key);
    await db.items.deleteOne({ _id: item._id, userId: req.session.userId });
    await addEvent(req.session.userId, 'Deleted ' + data.site);
    log('info', 'vault_delete', { userId: req.session.userId, itemId: item._id, ip: req.ip });
    res.json({ ok: true });
  });

  // API lookup: has this saved password appeared in a known breach?
  router.post('/vault/:id/breach-check', async function (req, res) {
    const item = await findOwned(req, res);
    if (!item) {
      return;
    }
    const data = open(item, req.session.key);
    let count;
    try {
      count = await pwnedCount(data.password, cfg.hibpBase, fetcher);
    } catch (err) {
      log('error', 'breach_lookup_failed', { userId: req.session.userId, reason: err.message });
      return res.status(502).json({ error: 'The breach lookup service is unavailable right now.' });
    }
    await db.items.updateOne({ _id: item._id, userId: req.session.userId }, { $set: { breachCount: count } });
    await addEvent(req.session.userId, 'Breach check run for ' + data.site);
    log('info', 'breach_check', { userId: req.session.userId, itemId: item._id, found: count > 0 });
    res.json({ count: count });
  });

  router.get('/activity', async function (req, res) {
    const events = await db.events.find({ userId: req.session.userId }).sort({ at: -1 }).limit(25).toArray();
    res.json({ events: events.map(function (e) { return { text: e.text, at: e.at }; }) });
  });

  return router;
};
