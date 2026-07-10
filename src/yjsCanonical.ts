import { createHash } from "node:crypto";

import { Schema, type MarkSpec, type NodeSpec } from "prosemirror-model";
import { prosemirrorJSONToYDoc, yDocToProsemirrorJSON } from "y-prosemirror";
import * as Y from "yjs";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function stableSortJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => stableSortJson(entry));
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const sortedKeys = Object.keys(value).sort();
  const normalized: Record<string, unknown> = {};
  sortedKeys.forEach((key) => {
    const nextValue = value[key];
    if (nextValue === undefined) {
      return;
    }
    normalized[key] = stableSortJson(nextValue);
  });
  return normalized;
}

function stripEmptyAttrs(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => stripEmptyAttrs(entry));
  }
  if (!isPlainObject(value)) {
    return value;
  }

  const normalized: Record<string, unknown> = {};
  Object.keys(value).forEach((key) => {
    const nextValue = stripEmptyAttrs(value[key]);
    if (nextValue === undefined) {
      return;
    }
    if (
      key === "attrs" &&
      isPlainObject(nextValue) &&
      Object.keys(nextValue).length === 0
    ) {
      return;
    }
    normalized[key] = nextValue;
  });
  return normalized;
}

type NodeGroup = "block" | "inline";

type NodeObservation = {
  sawTextChild: boolean;
  childTypes: Set<string>;
  parentTypes: Set<string>;
};

function ensureObservation(
  map: Map<string, NodeObservation>,
  nodeType: string,
): NodeObservation {
  let current = map.get(nodeType);
  if (!current) {
    current = {
      sawTextChild: false,
      childTypes: new Set<string>(),
      parentTypes: new Set<string>(),
    };
    map.set(nodeType, current);
  }
  return current;
}

function collectSchemaMetadata(
  node: Record<string, unknown>,
  nodeAttrs: Map<string, Set<string>>,
  markAttrs: Map<string, Set<string>>,
  nodeObservations: Map<string, NodeObservation>,
  parentType: string | null = null,
): void {
  const rawNodeType = typeof node.type === "string" ? node.type.trim() : "";
  if (rawNodeType) {
    if (rawNodeType !== "text") {
      const observation = ensureObservation(nodeObservations, rawNodeType);
      if (parentType) {
        observation.parentTypes.add(parentType);
      }
    }
  }

  if (rawNodeType && rawNodeType !== "text") {
    if (!nodeAttrs.has(rawNodeType)) {
      nodeAttrs.set(rawNodeType, new Set());
    }
    const attrs = node.attrs;
    if (isPlainObject(attrs)) {
      Object.keys(attrs).forEach((attrKey) => {
        nodeAttrs.get(rawNodeType)?.add(attrKey);
      });
    }
  }

  const marks = node.marks;
  if (Array.isArray(marks)) {
    marks.forEach((mark) => {
      if (!isPlainObject(mark)) {
        return;
      }
      const markType = typeof mark.type === "string" ? mark.type.trim() : "";
      if (!markType) {
        return;
      }
      if (!markAttrs.has(markType)) {
        markAttrs.set(markType, new Set());
      }
      if (isPlainObject(mark.attrs)) {
        Object.keys(mark.attrs).forEach((attrKey) => {
          markAttrs.get(markType)?.add(attrKey);
        });
      }
    });
  }

  const children = node.content;
  if (!Array.isArray(children) || !rawNodeType) {
    return;
  }

  const parentObservation =
    rawNodeType === "text"
      ? null
      : ensureObservation(nodeObservations, rawNodeType);

  children.forEach((child) => {
    if (!isPlainObject(child)) {
      return;
    }
    const childType = typeof child.type === "string" ? child.type.trim() : "";
    if (parentObservation && childType) {
      if (childType === "text") {
        parentObservation.sawTextChild = true;
      } else {
        parentObservation.childTypes.add(childType);
      }
    }
    collectSchemaMetadata(
      child,
      nodeAttrs,
      markAttrs,
      nodeObservations,
      rawNodeType,
    );
  });
}

function toAttrsSpec(
  keys: Set<string> | undefined,
): Record<string, { default: null }> | undefined {
  if (!keys || keys.size === 0) {
    return undefined;
  }
  const attrsSpec: Record<string, { default: null }> = {};
  Array.from(keys)
    .sort()
    .forEach((key) => {
      attrsSpec[key] = { default: null };
    });
  return attrsSpec;
}

function buildPermissiveSchema(contentJson: Record<string, unknown>): Schema {
  const nodeAttrs = new Map<string, Set<string>>();
  const markAttrs = new Map<string, Set<string>>();
  const nodeObservations = new Map<string, NodeObservation>();
  collectSchemaMetadata(contentJson, nodeAttrs, markAttrs, nodeObservations);

  const containerModes = new Map<string, NodeGroup>();
  nodeObservations.forEach((observation, nodeType) => {
    if (nodeType === "doc") {
      containerModes.set(nodeType, "block");
      return;
    }
    containerModes.set(nodeType, observation.sawTextChild ? "inline" : "block");
  });

  const nodeGroups = new Map<string, NodeGroup>();
  nodeObservations.forEach((observation, nodeType) => {
    if (nodeType === "doc") {
      nodeGroups.set(nodeType, "block");
      return;
    }
    if (observation.parentTypes.size === 0) {
      nodeGroups.set(nodeType, "block");
      return;
    }
    let inlineParents = 0;
    let blockParents = 0;
    observation.parentTypes.forEach((parentType) => {
      if (parentType === "doc") {
        blockParents += 1;
        return;
      }
      const parentMode = containerModes.get(parentType) || "block";
      if (parentMode === "inline") {
        inlineParents += 1;
      } else {
        blockParents += 1;
      }
    });
    if (inlineParents > 0 && blockParents === 0) {
      nodeGroups.set(nodeType, "inline");
      return;
    }
    if (blockParents > 0 && inlineParents === 0) {
      nodeGroups.set(nodeType, "block");
      return;
    }
    nodeGroups.set(nodeType, observation.sawTextChild ? "inline" : "block");
  });

  const nodeSpecs: Record<string, NodeSpec> = {
    doc: {
      attrs: toAttrsSpec(nodeAttrs.get("doc")),
      content: "block*",
    },
    text: {
      group: "inline",
    },
  };

  Array.from(nodeAttrs.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .forEach(([nodeType, attrs]) => {
      if (nodeType === "doc" || nodeType === "text") {
        return;
      }

      const observation = nodeObservations.get(nodeType);
      if (!observation) {
        return;
      }

      const childGroups = new Set<NodeGroup>();
      if (observation.sawTextChild) {
        childGroups.add("inline");
      }
      observation.childTypes.forEach((childType) => {
        childGroups.add(nodeGroups.get(childType) || "block");
      });

      let contentExpr: string | undefined;
      if (childGroups.size === 1) {
        contentExpr = `${Array.from(childGroups)[0]}*`;
      } else if (childGroups.size > 1) {
        const preferred = containerModes.get(nodeType) || "block";
        contentExpr = `${preferred}*`;
      }

      const group = nodeGroups.get(nodeType) || "block";
      nodeSpecs[nodeType] = {
        group,
        inline: group === "inline",
        content: contentExpr,
        attrs: toAttrsSpec(attrs),
      };
    });

  const markSpecs: Record<string, MarkSpec> = {};
  Array.from(markAttrs.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .forEach(([markType, attrs]) => {
      markSpecs[markType] = {
        attrs: toAttrsSpec(attrs),
      };
    });

  // Empty or minimally structured canonical payloads may not declare any block
  // node types, but the doc schema still requires "block*".
  // Provide a conservative fallback block node so bootstrap never crashes.
  const hasBlockNode = Object.entries(nodeSpecs).some(([nodeType, spec]) => {
    if (nodeType === "doc" || nodeType === "text") {
      return false;
    }
    const group = typeof spec.group === "string" ? spec.group : "";
    return group.includes("block");
  });
  if (!hasBlockNode) {
    nodeSpecs.paragraph = {
      group: "block",
      content: "inline*",
    };
  }

  return new Schema({
    nodes: nodeSpecs,
    marks: markSpecs,
  });
}

export function sha256Hex(value: Uint8Array | Buffer): string {
  return createHash("sha256").update(Buffer.from(value)).digest("hex");
}

// ---------------------------------------------------------------------------
// Canonical JSON validation (mirrors Django content_validation.py whitelist)
// ---------------------------------------------------------------------------

const ALLOWED_NODE_TYPES: ReadonlySet<string> = new Set([
  "doc",
  "text",
  "hardBreak",
  "paragraph",
  "heading",
  "blockquote",
  "bulletList",
  "orderedList",
  "listItem",
  "horizontalRule",
  "table",
  "tableRow",
  "tableCell",
  "tableHeader",
  "clauseNode",
  "signatureBlock",
  "pageBreak",
]);

const ALLOWED_MARK_TYPES: ReadonlySet<string> = new Set([
  "bold",
  "italic",
  "strike",
  "underline",
  "code",
  "link",
  "textStyle",
  "highlight",
  "commentThread",
  "redlineMark",
]);

const VALIDATE_MAX_DEPTH = 20;
const VALIDATE_MAX_NODES = 10_000;

class CanonicalValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalValidationError";
  }
}

function validateCanonicalNode(
  node: Record<string, unknown>,
  depth: number,
  counter: { count: number },
): void {
  if (depth > VALIDATE_MAX_DEPTH) {
    throw new CanonicalValidationError(
      `Maximum depth exceeded (${VALIDATE_MAX_DEPTH}).`,
    );
  }

  const nodeType = typeof node.type === "string" ? node.type.trim() : "";
  if (!nodeType) {
    throw new CanonicalValidationError("Node type is required.");
  }
  if (!ALLOWED_NODE_TYPES.has(nodeType)) {
    throw new CanonicalValidationError(`Unknown node type: ${nodeType}`);
  }

  counter.count += 1;
  if (counter.count > VALIDATE_MAX_NODES) {
    throw new CanonicalValidationError(
      `Maximum node count exceeded (${VALIDATE_MAX_NODES}).`,
    );
  }

  const marks = node.marks;
  if (Array.isArray(marks)) {
    if (nodeType !== "text") {
      throw new CanonicalValidationError(
        "Marks are only allowed on text nodes.",
      );
    }
    for (const mark of marks) {
      if (!isPlainObject(mark)) {
        throw new CanonicalValidationError("Each mark must be an object.");
      }
      const markType =
        typeof mark.type === "string" ? (mark.type as string).trim() : "";
      if (!markType || !ALLOWED_MARK_TYPES.has(markType)) {
        throw new CanonicalValidationError(`Unknown mark type: ${markType}`);
      }
    }
  }

  const content = node.content;
  if (Array.isArray(content)) {
    for (const child of content) {
      if (!isPlainObject(child)) {
        throw new CanonicalValidationError(
          "Every child node must be an object.",
        );
      }
      validateCanonicalNode(
        child as Record<string, unknown>,
        depth + 1,
        counter,
      );
    }
  }
}

/**
 * Validate canonical JSON against the allowed node/mark whitelist before
 * bootstrapping into Yjs.  Prevents transient injection of unknown
 * structures through the permissive schema builder.
 */
export function validateCanonicalJsonForBootstrap(
  contentJson: Record<string, unknown>,
): void {
  if (
    typeof contentJson.type !== "string" ||
    contentJson.type.trim() !== "doc"
  ) {
    throw new CanonicalValidationError("Root node type must be 'doc'.");
  }
  validateCanonicalNode(contentJson, 1, { count: 0 });
}

export function stateVectorSha256(doc: Y.Doc): string {
  const vector = Y.encodeStateVector(doc);
  return sha256Hex(vector);
}

export function validateYjsUpdate(update: Uint8Array): void {
  const validatorDoc = new Y.Doc();
  try {
    Y.applyUpdate(validatorDoc, update);
  } finally {
    validatorDoc.destroy();
  }
}

export function materializeCanonicalJsonFromDoc(
  doc: Y.Doc,
  fieldName: string = "content",
): Record<string, unknown> {
  const raw = yDocToProsemirrorJSON(doc, fieldName);
  const stripped = stripEmptyAttrs(raw);
  if (!isPlainObject(stripped)) {
    throw new Error("Materialized Yjs content is not a JSON object.");
  }
  const canonical = stableSortJson(stripped);
  if (!isPlainObject(canonical)) {
    throw new Error("Canonicalized Yjs JSON is not an object.");
  }
  return canonical;
}

export function bootstrapDocFromCanonicalJson(
  contentJson: Record<string, unknown>,
  fieldName: string = "content",
): Y.Doc {
  validateCanonicalJsonForBootstrap(contentJson);
  const schema = buildPermissiveSchema(contentJson);
  return prosemirrorJSONToYDoc(schema, contentJson, fieldName);
}
