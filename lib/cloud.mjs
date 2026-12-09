// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Optional Loop Cloud extension loader.
// Open-source Local Loop runs with zero cloud/ files present (HAS_CLOUD_EXTENSION === false).
// Hosted Loop Cloud deployments include the private cloud/ directory at ../cloud/index.mjs.
import { existsSync } from 'node:fs';

const CLOUD_ENTRY = new URL('../cloud/index.mjs', import.meta.url);
const CLOUD_DISABLED = process.env.LOOP_DISABLE_CLOUD_EXTENSION === '1';

export const HAS_CLOUD_EXTENSION = !CLOUD_DISABLED && existsSync(CLOUD_ENTRY);
export const cloud = HAS_CLOUD_EXTENSION ? await import(CLOUD_ENTRY.href) : null;
