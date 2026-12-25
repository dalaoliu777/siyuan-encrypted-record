import assert from "node:assert/strict";
import {test} from "node:test";
import {decodePayload, encodePayload} from "./blockFormat.ts";
import {CRYPTO, CryptoError} from "./crypto.ts";
import type {Bytes, RandomSource} from "./crypto.ts";
import {
    openStandalone,
    sealStandalone,
    Vault,
} from "./vault.ts";
import type {VaultRecord, VaultStorage} from "./vault.ts";

const FAST = 1_000;

function memoryStorage(initial: VaultRecord | null = null): VaultStorage & {current(): VaultRecord | null} {
    let record = initial;
    return {
        load: async () => record,
        save: async (next) => {
            record = next;
        },
        current: () => record,
    };
}

function fixedRandom(seed: number): RandomSource {
    return {
        bytes: (length): Bytes => Uint8Array.from({length}, (_, i) => (seed + i) & 0xff),
    };
}

/** 可手动触发的定时器宿主。 */
function fakeTimers() {
    let pending: (() => void) | null = null;
    return {
        host: {
            set: (callback: () => void) => {
                pending = callback;
                return Symbol("timer");
            },
            clear: () => {
                pending = null;
            },
        },
        fire() {
            const callback = pending;
            pending = null;
            callback?.();
        },
        isArmed: () => pending !== null,
    };
}

function makeVault(options: {autoLockMs?: number; timers?: ReturnType<typeof fakeTimers>["host"]} = {}) {
    const storage = memoryStorage();
    const vault = new Vault({
        storage,
        iterations: FAST,
        random: fixedRandom(42),
        timers: options.timers,
        autoLockMs: options.autoLockMs ?? 0,
    });
    return {vault, storage};
}

test("setup creates a record and unlocks; lock discards the key", async () => {
    const {vault, storage} = makeVault();
    await vault.init();
    assert.equal(vault.isSetup, false);
    await vault.setup("pw");
    assert.equal(vault.isSetup, true);
    assert.equal(vault.isUnlocked, true);
    const record = storage.current()!;
    assert.equal(record.version, 1);
    assert.equal(record.iterations, FAST);
    assert.ok(record.salt && record.wrappedDek, "salt and wrapped DEK are persisted");
    assert.ok(!JSON.stringify(record).includes("pw"), "password is never stored");

    vault.lock();
    assert.equal(vault.isUnlocked, false);
    await assert.rejects(vault.sealBlock("x"), (e: unknown) =>
        e instanceof CryptoError && e.reason === "locked");
});

test("setup cannot run twice", async () => {
    const {vault} = makeVault();
    await vault.setup("pw");
    await assert.rejects(vault.setup("pw2"), (e: unknown) =>
        e instanceof CryptoError && e.reason === "malformed");
});

test("unlock succeeds with the right password and fails with the wrong one", async () => {
    const storage = memoryStorage();
    const vault = new Vault({storage, iterations: FAST, random: fixedRandom(42), autoLockMs: 0});
    await vault.setup("right");
    vault.lock();
    assert.equal(await vault.unlock("wrong"), false);
    assert.equal(vault.isUnlocked, false);
    assert.equal(await vault.unlock("right"), true);
    assert.equal(vault.isUnlocked, true);
});

test("a fresh vault instance restores from storage", async () => {
    const storage = memoryStorage();
    const first = new Vault({storage, iterations: FAST, random: fixedRandom(1), autoLockMs: 0});
    await first.setup("pw");
    const payload = await first.sealBlock("persisted secret");

    const second = new Vault({storage, iterations: FAST, random: fixedRandom(1), autoLockMs: 0});
    await second.init();
    assert.equal(second.isSetup, true);
    assert.equal(await second.unlock("pw"), true);
    assert.equal(await second.openBlock(decodePayload(encodePayload(payload))!), "persisted secret");
});

test("sealed blocks survive a password change", async () => {
    const storage = memoryStorage();
    const vault = new Vault({storage, iterations: FAST, random: fixedRandom(42), autoLockMs: 0});
    await vault.setup("old");
    const payload = await vault.sealBlock("survives rewrap");
    const oldRecord = storage.current()!;

    await vault.changePassword("old", "new");
    assert.equal(vault.isUnlocked, true, "stays unlocked across the change");
    const newRecord = storage.current()!;
    assert.notEqual(newRecord.wrappedDek, oldRecord.wrappedDek, "DEK is re-wrapped");
    assert.equal(await vault.openBlock(payload), "survives rewrap", "DEK itself is unchanged");

    vault.lock();
    assert.equal(await vault.unlock("old"), false, "old password no longer works");
    assert.equal(await vault.unlock("new"), true);
    assert.equal(await vault.openBlock(payload), "survives rewrap");
});

test("a password change under a real random source rotates the salt", async () => {
    const storage = memoryStorage();
    const vault = new Vault({storage, iterations: FAST, autoLockMs: 0});
    await vault.setup("old");
    const before = storage.current()!.salt;
    await vault.changePassword("old", "new");
    assert.notEqual(storage.current()!.salt, before);
});

test("verifyPassword checks the master password without changing lock state", async () => {
    const {vault} = makeVault();
    await vault.setup("pw");
    assert.equal(await vault.verifyPassword("pw"), true);
    assert.equal(await vault.verifyPassword("wrong"), false);
    assert.equal(vault.isUnlocked, true);
    vault.lock();
    assert.equal(await vault.verifyPassword("pw"), true);
    assert.equal(await vault.verifyPassword("wrong"), false);
    assert.equal(vault.isUnlocked, false, "verifyPassword must not unlock");
});

test("changePassword works while locked and keeps the vault locked", async () => {
    const {vault} = makeVault();
    await vault.setup("pw");
    const payload = await vault.sealBlock("locked-change secret");
    vault.lock();
    await vault.changePassword("pw", "next");
    assert.equal(vault.isUnlocked, false);
    assert.equal(await vault.verifyPassword("pw"), false);
    assert.equal(await vault.verifyPassword("next"), true);
    assert.equal(await vault.unlock("next"), true);
    assert.equal(await vault.openBlock(payload), "locked-change secret");
});

test("changePassword rejects an incorrect current password and leaves the record untouched", async () => {
    const {vault, storage} = makeVault();
    await vault.setup("pw");
    const before = JSON.stringify(storage.current());
    await assert.rejects(vault.changePassword("wrong", "next"), (e: unknown) =>
        e instanceof CryptoError && e.reason === "wrong-key-or-tampered");
    assert.equal(JSON.stringify(storage.current()), before, "record unchanged after failure");
    vault.lock();
    assert.equal(await vault.unlock("pw"), true, "old password still valid after failure");
});

test("sealBlock produces master payloads; openBlock rejects standalone ones", async () => {
    const {vault} = makeVault();
    await vault.setup("pw");
    const payload = await vault.sealBlock("hello");
    assert.equal(payload.mode, "master");
    assert.equal(payload.salt, null);
    assert.equal(await vault.openBlock(payload), "hello");
    await assert.rejects(
        vault.openBlock({mode: "standalone", salt: new Uint8Array(16), iv: payload.iv, ciphertext: payload.ciphertext}),
        (e: unknown) => e instanceof CryptoError && e.reason === "malformed");
});

test("each sealBlock call uses a fresh IV under a real random source", async () => {
    const storage = memoryStorage();
    const vault = new Vault({storage, iterations: FAST, autoLockMs: 0});
    await vault.setup("pw");
    const a = await vault.sealBlock("same text");
    const b = await vault.sealBlock("same text");
    assert.notDeepEqual([...a.iv], [...b.iv]);
    assert.notDeepEqual([...a.ciphertext], [...b.ciphertext]);
});

test("standalone passphrase blocks are independent of the vault", async () => {
    const payload = await sealStandalone("shared note", "share-pw", fixedRandom(7), FAST);
    assert.equal(payload.mode, "standalone");
    assert.ok(payload.salt);
    assert.equal(await openStandalone(payload, "share-pw", FAST), "shared note");
    await assert.rejects(openStandalone(payload, "share-pw-wrong", FAST), (e: unknown) =>
        e instanceof CryptoError && e.reason === "wrong-key-or-tampered");
});

test("auto-lock fires after inactivity and touch postpones it", async () => {
    const timers = fakeTimers();
    const {vault} = makeVault({autoLockMs: 5_000, timers: timers.host});
    await vault.setup("pw");
    assert.ok(timers.isArmed(), "unlock arms the timer");
    timers.fire();
    assert.equal(vault.isUnlocked, false, "timer expiry locks the vault");
    assert.equal(timers.isArmed(), false, "locked vault has no timer");

    assert.equal(await vault.unlock("pw"), true);
    assert.ok(timers.isArmed());
    vault.touch();
    assert.ok(timers.isArmed(), "touch re-arms");
    vault.lock();
    assert.equal(timers.isArmed(), false);
    vault.touch();
    assert.equal(timers.isArmed(), false, "touch on a locked vault does nothing");
});

test("autoLockMs = 0 disables auto-lock", async () => {
    const timers = fakeTimers();
    const {vault} = makeVault({autoLockMs: 0, timers: timers.host});
    await vault.setup("pw");
    assert.equal(timers.isArmed(), false);
    assert.equal(vault.isUnlocked, true);
});

test("default iteration count matches the crypto constant", () => {
    assert.equal(CRYPTO.kdfIterations, 310_000);
});
