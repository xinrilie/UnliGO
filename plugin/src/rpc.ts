import { Rpc } from "@opencode/plugin"

// The Desktop GUI half has no filesystem access, so it never reads the control token or the local
// session database itself: it asks here, over the server's own authenticated RPC channel. The
// control token goes back as a bearer header to the loopback control API; usage is a JSON string
// because the payload is a nested table the GUI parses before rendering.
export const InfiniteRpc = Rpc.define({
  id: "opencode.infinite",
  methods: {
    control: {
      input: { type: "object", additionalProperties: false },
      output: {
        type: "object",
        properties: { token: { type: "string" } },
        required: ["token"],
        additionalProperties: false,
      },
    },
    usage: {
      input: {
        type: "object",
        properties: { days: { type: "integer", minimum: 1, maximum: 366 } },
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { json: { type: "string" } },
        required: ["json"],
        additionalProperties: false,
      },
    },
  },
  events: {},
})
