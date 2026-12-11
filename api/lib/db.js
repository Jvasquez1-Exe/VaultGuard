'use strict';

const cfg = require('./config');

// Tiny in-memory stand-in for MongoDB. Used only for tests and quick local runs
// (DB_DRIVER=memory). It supports just the calls this app makes.
function memoryCollection(uniqueFields) {
  let docs = [];

  function matches(doc, filter) {
    return Object.keys(filter).every(function (key) {
      return doc[key] === filter[key];
    });
  }

  function cursor(list) {
    return {
      sort: function (spec) {
        const key = Object.keys(spec)[0];
        const dir = spec[key];
        list = list.slice().sort(function (a, b) {
          return a[key] < b[key] ? -dir : a[key] > b[key] ? dir : 0;
        });
        return this;
      },
      limit: function (n) {
        list = list.slice(0, n);
        return this;
      },
      toArray: async function () {
        return list.map(function (d) {
          return structuredClone(d);
        });
      }
    };
  }

  return {
    findOne: async function (filter) {
      const doc = docs.find(function (d) {
        return matches(d, filter);
      });
      return doc ? structuredClone(doc) : null;
    },
    find: function (filter) {
      return cursor(
        docs.filter(function (d) {
          return matches(d, filter);
        })
      );
    },
    insertOne: async function (doc) {
      for (const field of uniqueFields) {
        if (docs.some(function (d) { return d[field] === doc[field]; })) {
          const err = new Error('duplicate key');
          err.code = 11000;
          throw err;
        }
      }
      docs.push(structuredClone(doc));
      return { insertedId: doc._id };
    },
    updateOne: async function (filter, update) {
      const doc = docs.find(function (d) {
        return matches(d, filter);
      });
      if (doc) {
        Object.assign(doc, structuredClone(update.$set));
      }
      return { matchedCount: doc ? 1 : 0 };
    },
    deleteOne: async function (filter) {
      const before = docs.length;
      const index = docs.findIndex(function (d) {
        return matches(d, filter);
      });
      if (index >= 0) {
        docs.splice(index, 1);
      }
      return { deletedCount: before - docs.length };
    }
  };
}

async function connect() {
  if (cfg.dbDriver === 'memory') {
    return {
      users: memoryCollection(['username', 'email']),
      items: memoryCollection([]),
      events: memoryCollection([]),
      close: async function () {}
    };
  }

  const { MongoClient } = require('mongodb');
  const client = new MongoClient(cfg.mongoUrl);
  await client.connect();
  const db = client.db();
  await db.collection('users').createIndex({ username: 1 }, { unique: true });
  await db.collection('users').createIndex({ email: 1 }, { unique: true });
  await db.collection('items').createIndex({ userId: 1 });
  await db.collection('events').createIndex({ userId: 1, at: -1 });
  return {
    users: db.collection('users'),
    items: db.collection('items'),
    events: db.collection('events'),
    close: function () {
      return client.close();
    }
  };
}

module.exports = { connect };
