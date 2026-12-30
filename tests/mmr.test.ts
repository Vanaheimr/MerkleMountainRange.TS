import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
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

    assert.equal(mmr.leafCount, 17n);
    assert.equal(mmr.size, MmrPosition.leafCountToSize(17n));
    assert.equal(mmr.computeRoot().length, 32);
    assert.equal(mmr.verifyInternalConsistency(), true);
    mmr.close();
  });

  it("verifies inclusion proofs for all leaves and rejects tampered proofs", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    let root: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 19; i++) {
      root = mmr.append(Buffer.from(`item-${i}`)).root;
    }

    for (let li = 0n; li < 19n; li++) {
      const proof = mmr.createInclusionProof(li);
      assert.equal(MerkleMountainRange.verifyInclusionProof(hasher, proof, root), true);
    }

    const p5 = mmr.createInclusionProof(5n);
    const tamperedHash = Uint8Array.from(p5.leafHash);
    tamperedHash[0] ^= 0xff;
    assert.equal(
      MerkleMountainRange.verifyInclusionProof(hasher, { ...p5, leafHash: tamperedHash }, root),
      false,
    );
    assert.equal(
      MerkleMountainRange.verifyInclusionProof(hasher, { ...p5, leafIndex: 6n }, root),
      false,
    );
    mmr.close();
  });

  it("validates consistency proofs for all pairs", () => {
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
        assert.equal(
          MerkleMountainRange.verifyConsistencyProof(
            hasher,
            proof,
            rootBySize.get(sizes[i])!,
            rootBySize.get(sizes[j])!,
          ),
          true,
          `${sizes[i]} -> ${sizes[j]}`,
        );
      }
    }
    mmr.close();
  });

  it("rejects invalid store size in constructor", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    store.append(new Uint8Array(hasher.hashSize));
    store.append(new Uint8Array(hasher.hashSize));
    assert.throws(() => new MerkleMountainRange(store, hasher), InvalidDataError);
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
        assert.equal(mmr.size, 4n);
        rootAfter3 = mmr.computeRoot();
        mmr.close();
      }

      fs.appendFileSync(file, new Uint8Array(hasher.hashSize * 2));

      {
        const store = FileMmrStore.open(file, hasher.hashSize);
        const mmr = new MerkleMountainRange(store, hasher);
        assert.equal(mmr.size, 4n);
        assert.equal(mmr.leafCount, 3n);
        assert.deepEqual(mmr.computeRoot(), rootAfter3);
        assert.equal(mmr.verifyInternalConsistency(), true);

        mmr.append(Buffer.from("e-3"));
        assert.equal(mmr.size, 7n);
        assert.equal(mmr.verifyInternalConsistency(), true);
        mmr.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifies historical inclusion proofs and consistency from zero", () => {
    const hasher = new Sha256MmrHasher();
    const store = new InMemoryMmrStore(hasher.hashSize);
    const mmr = new MerkleMountainRange(store, hasher);
    const emptyRoot = mmr.computeRoot();
    assert.equal(emptyRoot.length, 32);

    const roots = new Map<bigint, Uint8Array>();
    for (let i = 0; i < 20; i++) {
      const r = mmr.append(Buffer.from(`hist-${i}`));
      roots.set(r.newSize, r.root);
    }

    const histSize = MmrPosition.leafCountToSize(9n);
    const histProof = mmr.createInclusionProof(4n, histSize);
    assert.equal(
      MerkleMountainRange.verifyInclusionProof(hasher, histProof, roots.get(histSize)!),
      true,
    );
    assert.equal(
      MerkleMountainRange.verifyInclusionProof(hasher, histProof, mmr.computeRoot()),
      false,
    );

    const fromZero = mmr.createConsistencyProof(0n, mmr.size);
    assert.equal(
      MerkleMountainRange.verifyConsistencyProof(hasher, fromZero, emptyRoot, mmr.computeRoot()),
      true,
    );
    mmr.close();
  });
});
