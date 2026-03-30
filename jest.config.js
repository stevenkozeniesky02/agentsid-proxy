/** @type {import("jest").Config} */
export default {
  preset: "ts-jest/presets/default-esm",
  testEnvironment: "node",
  extensionsToTreatAsEsm: [".ts"],
  moduleNameMapper: {
    // Strip .js extensions from imports so ts-jest resolves .ts files
    "^(\\.{1,2}/.*)\\.js$": "$1",
  },
  transform: {
    "^.+\\.ts$": [
      "ts-jest",
      {
        useESM: true,
        tsconfig: {
          noUnusedLocals: false,
          noUnusedParameters: false,
          types: ["jest", "node"],
          module: "ESNext",
          moduleResolution: "bundler",
        },
      },
    ],
  },
  testMatch: [
    "**/tests/unit/**/*.test.ts",
    "**/tests/conformance/**/*.test.ts",
  ],
  collectCoverageFrom: [
    "src/**/*.ts",
    "!src/cli/**",
    "!src/**/*.d.ts",
  ],
  coverageThreshold: {
    global: {
      lines: 80,
      branches: 75,
      functions: 80,
    },
  },
};
