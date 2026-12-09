// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Pure functional middleware composition for Loop's MCP handler pipeline.
// Zero dependencies, pure Node.js 22 ESM.

export const MCP_ACTIONS = Object.freeze(['search', 'inspect', 'save', 'run']);

function canWriteProp(obj, prop) {
  if (!obj || typeof obj !== 'object') return false;
  const desc = Object.getOwnPropertyDescriptor(obj, prop);
  if (desc) return Boolean(desc.writable || desc.set);
  return Object.isExtensible(obj);
}

function validateMiddlewareList(list) {
  if (!Array.isArray(list)) {
    throw new TypeError('middlewares must be an array of functions.');
  }
  const stack = new Array(list.length);
  for (let i = 0; i < list.length; i += 1) {
    const fn = list[i];
    if (typeof fn !== 'function') {
      throw new TypeError(`Middleware at index ${i} must be a function.`);
    }
    stack[i] = fn;
  }
  return stack;
}

/**
 * Composes an ordered list of `(ctx, next) => ...` middlewares into an onion-model pipeline.
 */
export function composeMiddleware(middlewares) {
  const stack = validateMiddlewareList(middlewares);

  return async function runPipeline(ctx, finalHandler) {
    if (finalHandler !== undefined && typeof finalHandler !== 'function') {
      throw new TypeError('finalHandler must be a function.');
    }

    const writableResult = canWriteProp(ctx, 'result');
    let result = ctx && typeof ctx === 'object' ? ctx.result : undefined;
    let index = -1;

    async function dispatch(i) {
      if (i <= index) {
        throw new Error('next() called multiple times');
      }
      index = i;

      const fn = i < stack.length ? stack[i] : finalHandler;
      if (!fn) return result;

      const returned = i < stack.length
        ? await fn(ctx, () => dispatch(i + 1))
        : await fn(ctx);

      if (returned !== undefined) {
        result = returned;
        if (writableResult) ctx.result = returned;
      } else if (writableResult) {
        result = ctx.result;
      }
      return result;
    }

    return dispatch(0);
  };
}
