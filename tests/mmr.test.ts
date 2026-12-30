import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  FileMmrStore,
  InMemoryMmrStore,
  InvalidDataError,
  MerkleMountainRange,
  MmrPosition,
  Sha256MmrHasher,
} from "../src/index.js";

describe("MerkleMountainRange", () => {
  it("appends 17 leaves with expected size and root length", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    for (let i = 0; i < 17; i++) mmr.append(Buffer.from(`e-${i}`));

    expect(mmr.leafCount).toBe(17n);
    expect(mmr.size).toBe(MmrPosition.leafCountToSize(17n));
    expect(mmr.computeRoot().length).toBe(32);
    expect(mmr.verifyInternalConsistency()).toBe(true);
    mmr.close();
  });

  it("verifies inclusion proofs for all leaves", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    let root: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 19; i++) {
      root = mmr.append(Buffer.from(`item-${i}`)).root;
    }

    for (let li = 0n; li < 19n; li++) {
      const proof = mmr.createInclusionProof(li);
      expect(MerkleMountainRange.verifyInclusionProof(hasher, proof, root)).toBe(true);
    }
    mmr.close();
  });

  it("rejects tampered inclusion proof leaf hash", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    let root: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 15; i++) root = mmr.append(Buffer.from(`item-${i}`)).root;

    const p5 = mmr.createInclusionProof(5n);
    const tamperedHash = Uint8Array.from(p5.leafHash);
    tamperedHash[0] ^= 0xff;
    expect(
      MerkleMountainRange.verifyInclusionProof(hasher, { ...p5, leafHash: tamperedHash }, root),
    ).toBe(false);
    mmr.close();
  });

  it("rejects tampered inclusion proof leaf index", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    let root: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 15; i++) root = mmr.append(Buffer.from(`item-${i}`)).root;

    const p5 = mmr.createInclusionProof(5n);
    expect(MerkleMountainRange.verifyInclusionProof(hasher, { ...p5, leafIndex: 6n }, root)).toBe(
      false,
    );
    mmr.close();
  });

  it("rejects tampered inclusion proof sibling hash", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    let root: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 15; i++) root = mmr.append(Buffer.from(`item-${i}`)).root;

    const p5 = mmr.createInclusionProof(5n);
    expect(p5.path.length).toBeGreaterThan(0);
    const badPath = p5.path.map((s) => Uint8Array.from(s));
    badPath[0][0] ^= 0x01;
    expect(
      MerkleMountainRange.verifyInclusionProof(hasher, { ...p5, path: badPath }, root),
    ).toBe(false);
    mmr.close();
  });

  it("validates consistency proofs for all pairs (0..23)", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    const rootBySize = new Map<bigint, Uint8Array>();

    for (let i = 0; i < 23; i++) {
      const r = mmr.append(Buffer.from(`c-${i}`));
      rootBySize.set(r.newSize, r.root);
    }

    const sizes = [...rootBySize.keys()];
    for (let i = 0; i < sizes.length; i++) {
      for (let j = i; j < sizes.length; j++) {
        const proof = mmr.createConsistencyProof(sizes[i], sizes[j]);
        expect(
          MerkleMountainRange.verifyConsistencyProof(
            hasher,
            proof,
            rootBySize.get(sizes[i])!,
            rootBySize.get(sizes[j])!,
          ),
        ).toBe(true);
      }
    }
    mmr.close();
  });

  it("rejects invalid store size in constructor", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    store.append(new Uint8Array(hasher.hashSize));
    store.append(new Uint8Array(hasher.hashSize));
    expect(() => new MerkleMountainRange(store, hasher)).toThrow(InvalidDataError);
    store.close();
  });

  it("truncates incomplete peak rollup on FileMmrStore reopen", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-rollup-"));
    try {
      const hasher = new Sha256MmrHasher();
      const file = path.join(dir, "mmr.dat");
      let rootAfter3: Uint8Array;
      {
        const store = FileMmrStore.open(file, hasher.hashSize);
        const mmr = new MerkleMountainRange(store, hasher);
        for (let i = 0; i < 3; i++) mmr.append(Buffer.from(`e-${i}`));
        expect(mmr.size).toBe(4n);
        rootAfter3 = mmr.computeRoot();
        mmr.close();
      }

      fs.appendFileSync(file, new Uint8Array(hasher.hashSize * 2));

      {
        const store = FileMmrStore.open(file, hasher.hashSize);
        const mmr = new MerkleMountainRange(store, hasher);
        expect(mmr.size).toBe(4n);
        expect(mmr.leafCount).toBe(3n);
        expect(mmr.computeRoot()).toEqual(rootAfter3);
        expect(mmr.verifyInternalConsistency()).toBe(true);

        mmr.append(Buffer.from("e-3"));
        expect(mmr.size).toBe(7n);
        expect(mmr.verifyInternalConsistency()).toBe(true);
        mmr.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists and reopens FileMmrStore with identical roots", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmmr-file-"));
    try {
      const hasher = new Sha256MmrHasher();
      const file = path.join(dir, "mmr.dat");
      let root: Uint8Array;
      {
        const mmr = new MerkleMountainRange(FileMmrStore.open(file, hasher.hashSize), hasher);
        for (let i = 0; i < 30; i++) mmr.append(Buffer.from(`f-${i}`));
        root = mmr.computeRoot();
        mmr.close();
      }
      {
        const mmr = new MerkleMountainRange(FileMmrStore.open(file, hasher.hashSize), hasher);
        expect(mmr.leafCount).toBe(30n);
        expect(mmr.computeRoot()).toEqual(root);
        expect(mmr.verifyInternalConsistency()).toBe(true);
        mmr.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifies historical inclusion proof against historical root and rejects against newer root", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    const roots = new Map<bigint, Uint8Array>();
    for (let i = 0; i < 20; i++) {
      const r = mmr.append(Buffer.from(`hist-${i}`));
      roots.set(r.newSize, r.root);
    }

    const histSize = MmrPosition.leafCountToSize(9n);
    const histProof = mmr.createInclusionProof(4n, histSize);
    expect(MerkleMountainRange.verifyInclusionProof(hasher, histProof, roots.get(histSize)!)).toBe(
      true,
    );
    expect(MerkleMountainRange.verifyInclusionProof(hasher, histProof, mmr.computeRoot())).toBe(
      false,
    );
    mmr.close();
  });

  it("verifies empty MMR root and consistency proof from zero", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    const emptyRoot = mmr.computeRoot();
    expect(emptyRoot.length).toBe(32);

    for (let i = 0; i < 12; i++) mmr.append(Buffer.from(`zero-${i}`));
    const fromZero = mmr.createConsistencyProof(0n, mmr.size);
    expect(
      MerkleMountainRange.verifyConsistencyProof(hasher, fromZero, emptyRoot, mmr.computeRoot()),
    ).toBe(true);
    mmr.close();
  });
});
