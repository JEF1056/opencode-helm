export const HELM_RPC = {
  id: "helm",
  methods: {
    getSessionState: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
        },
        required: ["sessionID"],
      },
      output: {
        type: "object",
        additionalProperties: true,
      },
    },
  },
  events: {
    updated: {
      schema: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
        },
        required: ["sessionID"],
      },
    },
  },
};
