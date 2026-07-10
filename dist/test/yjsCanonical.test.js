import { describe, expect, it } from "vitest";
import * as Y from "yjs";
import { bootstrapDocFromCanonicalJson, materializeCanonicalJsonFromDoc, validateYjsUpdate, } from "../yjsCanonical.js";
describe("yjs canonical materialization", () => {
    it("round-trips canonical JSON through Yjs equivalently", () => {
        const source = {
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    attrs: { align: "left" },
                    content: [
                        {
                            type: "text",
                            text: "Deterministic checkpoint",
                            marks: [{ type: "bold" }],
                        },
                    ],
                },
            ],
        };
        const seeded = bootstrapDocFromCanonicalJson(source, "content");
        const materialized = materializeCanonicalJsonFromDoc(seeded, "content");
        seeded.destroy();
        expect(materialized).toEqual({
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    attrs: { align: "left" },
                    content: [
                        {
                            type: "text",
                            text: "Deterministic checkpoint",
                            marks: [{ type: "bold" }],
                        },
                    ],
                },
            ],
        });
    });
    it("produces deterministic serialization for the same Yjs state", () => {
        const doc = new Y.Doc();
        const seeded = bootstrapDocFromCanonicalJson({
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    content: [{ type: "text", text: "A" }],
                },
            ],
        }, "content");
        Y.applyUpdate(doc, Y.encodeStateAsUpdate(seeded));
        seeded.destroy();
        const first = materializeCanonicalJsonFromDoc(doc, "content");
        const second = materializeCanonicalJsonFromDoc(doc, "content");
        expect(JSON.stringify(first)).toBe(JSON.stringify(second));
        doc.destroy();
    });
    it("rejects invalid Yjs updates during validation", () => {
        const invalid = new Uint8Array([255, 1, 2, 3, 4]);
        expect(() => validateYjsUpdate(invalid)).toThrow();
    });
    it("bootstraps empty canonical docs without requiring predeclared block nodes", () => {
        const seeded = bootstrapDocFromCanonicalJson({
            type: "doc",
            content: [],
        }, "content");
        const materialized = materializeCanonicalJsonFromDoc(seeded, "content");
        seeded.destroy();
        expect(materialized).toEqual({
            type: "doc",
            content: [],
        });
    });
});
