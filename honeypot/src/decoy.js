'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

// All data served by the decoy is synthetic. Nothing here is real customer,
// vehicle or operator data, and nothing is persisted except the honeytokens.

const CAR_CATALOGUE = [
  { id: 1, name: 'BMW', models: ['i3', 'i4', 'iX'] },
  { id: 2, name: 'Hyundai', models: ['Kona Electric', 'IONIQ 5', 'IONIQ 6'] },
  { id: 3, name: 'Nissan', models: ['Leaf', 'Ariya'] },
  { id: 4, name: 'Tesla', models: ['Model 3', 'Model Y', 'Model S'] },
  { id: 5, name: 'Volkswagen', models: ['ID.3', 'ID.4', 'ID.5'] },
];

const POWER_KW = 7.4;
const PRICE_PER_KWH = 0.2;
const MAX_SESSIONS = 500;

function randomInt(min, max) {
  return crypto.randomInt(min, max + 1);
}

function fakePlate() {
  const letters = () => String.fromCharCode(randomInt(65, 90), randomInt(65, 90));
  return `${letters()}-${String(randomInt(0, 99)).padStart(2, '0')}-${letters()}`;
}

function cost(minutes) {
  return Number(((minutes / 60) * POWER_KW * PRICE_PER_KWH).toFixed(2));
}

function createDecoy({ now = () => Date.now() } = {}) {
  const makes = CAR_CATALOGUE.map(({ id, name }) => ({ id, name }));
  const models = [];
  let modelId = 1;
  for (const make of CAR_CATALOGUE) {
    for (const name of make.models) models.push({ id: modelId++, make_id: make.id, name });
  }

  const stations = Array.from({ length: 6 }, (_, i) => ({
    id: `EVSE-${String(i + 1).padStart(4, '0')}`,
    name: `Charging Point ${i + 1}`,
    vendor: 'GenericCharge',
    model: i % 2 ? 'AC22-Duo' : 'AC7-Wall',
    firmware: `1.${randomInt(2, 4)}.${randomInt(0, 9)}`,
    ocpp: '1.6J',
    connectors: [
      { id: 1, type: 'Type2', max_kw: POWER_KW, status: ['Available', 'Charging', 'Preparing'][i % 3] },
    ],
  }));

  const sessions = new Map();
  let nextSessionId = randomInt(1000, 4000);

  function seedSession(minutesAgo, planned) {
    const make = makes[randomInt(0, makes.length - 1)];
    const makeModels = models.filter((m) => m.make_id === make.id);
    const model = makeModels[randomInt(0, makeModels.length - 1)];
    const id = nextSessionId++;
    sessions.set(id, {
      id,
      customer_name: `Customer ${id}`,
      license_plate: fakePlate(),
      car_make: make.name,
      car_model: model.name,
      station_id: stations[randomInt(0, stations.length - 1)].id,
      start_time: new Date(now() - minutesAgo * 60_000).toISOString(),
      end_time: null,
      planned_duration: planned,
      cost: cost(planned),
    });
  }
  for (let i = 0; i < 4; i += 1) seedSession(randomInt(5, 50), randomInt(30, 120));

  function startSession({ customer_name, license_plate, car_make_id, car_model_id, minutes }) {
    const make = makes.find((m) => m.id === Number(car_make_id));
    const model = models.find((m) => m.id === Number(car_model_id) && m.make_id === Number(car_make_id));
    const planned = Number.parseInt(minutes, 10);
    if (!customer_name || !license_plate || !make || !model || !Number.isFinite(planned) || planned < 1 || planned > 720) {
      return null;
    }
    if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
    const id = nextSessionId++;
    const session = {
      id,
      customer_name: String(customer_name).slice(0, 100),
      license_plate: String(license_plate).slice(0, 15),
      car_make: make.name,
      car_model: model.name,
      station_id: stations[0].id,
      start_time: new Date(now()).toISOString(),
      end_time: null,
      planned_duration: planned,
      cost: cost(planned),
    };
    sessions.set(id, session);
    return session;
  }

  function stopSession(id) {
    const session = sessions.get(Number(id));
    if (!session) return null;
    if (!session.end_time) {
      const minutes = Math.max(1, Math.round((now() - Date.parse(session.start_time)) / 60_000));
      session.end_time = new Date(now()).toISOString();
      session.actual_duration = minutes;
      session.cost = cost(minutes);
    }
    return session;
  }

  return {
    brandVersion: '2.3.1',
    makes,
    modelsFor: (makeId) => models.filter((m) => m.make_id === Number(makeId)).map(({ id, name }) => ({ id, name })),
    stations,
    startSession,
    stopSession,
    activeSessions: () => [...sessions.values()].filter((s) => !s.end_time),
    allSessions: () => [...sessions.values()].reverse(),
    stats: () => {
      const all = [...sessions.values()];
      return {
        total_sessions: all.length + 1873,
        active_sessions: all.filter((s) => !s.end_time).length,
        energy_kwh_month: 12873.4,
        revenue_eur_month: 2574.68,
        stations_online: stations.length - 1,
      };
    },
  };
}

// Honeytokens: fake secrets served by the .env and .git lures. They are
// random, generated on first start and stored next to the logs so that a
// later reuse (for example as an admin password or an OCPP Basic auth key)
// can be recognised and tagged, even after a restart.
const HONEYTOKEN_NAMES = ['DB_PASSWORD', 'JWT_SECRET', 'OCPP_BASIC_AUTH_KEY', 'ADMIN_API_TOKEN', 'MQTT_PASSWORD'];

function loadHoneytokens(dir) {
  const file = path.join(dir, 'honeytokens.json');
  let tokens = null;
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (HONEYTOKEN_NAMES.every((n) => typeof parsed[n] === 'string' && parsed[n].length >= 16)) tokens = parsed;
  } catch {
    tokens = null;
  }
  if (!tokens) {
    tokens = Object.fromEntries(HONEYTOKEN_NAMES.map((n) => [n, crypto.randomBytes(18).toString('base64url')]));
    fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
    fs.writeFileSync(file, `${JSON.stringify(tokens, null, 2)}\n`, { mode: 0o600 });
  }
  const byValue = new Map(Object.entries(tokens).map(([name, value]) => [value, name]));
  return {
    values: tokens,
    // Returns the names of every honeytoken found in the given text.
    find(text) {
      if (!text) return [];
      const found = [];
      for (const [value, name] of byValue) if (text.includes(value)) found.push(name);
      return found;
    },
  };
}

module.exports = { createDecoy, loadHoneytokens, HONEYTOKEN_NAMES };
