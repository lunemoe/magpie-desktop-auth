// Built-in transport protocol. UI names are neutral; technical identifiers are required by the remote API.
export const DEFAULT_PROTOCOL = {
  "serviceName": "Desktop",
  "helpUrl": "",
  "api": "https://api.freecode.sh",
  "auth": "https://auth.freecode.sh",
  "clientId": "freecode-cli",
  "scope": "openid profile email offline_access freecode:inference",
  "tokenPath": "/api/auth/oauth2/token",
  "deviceCodePath": "/api/auth/device/code",
  "serverTimePath": "/api/auth/freecode/time",
  "usagePath": "/api/workspace/usage",
  "fundedModelsPath": "/api/workspace/funded-models?launches=1",
  "sessionPath": "/api/auth/get-session",
  "inferenceBase": "/api/workspace/inference/v1",
  "turnPath": "/api/workspace/account-slots/turn",
  "slotStatusPath": "/api/workspace/account-slots/status",
  "clientVersion": "0.1.0-rc.2049",
  "userAgent": "opencode/latest/2.5.1/cli",
  "headers": {
    "serverTime": "x-freecode-server-time",
    "version": "x-freecode-version",
    "platform": "x-freecode-platform",
    "architecture": "x-freecode-architecture",
    "deviceLabel": "x-freecode-device-label",
    "timezone": "x-freecode-timezone",
    "installation": "x-freecode-installation",
    "machineIdentity": "x-freecode-machine-identity",
    "surface": "x-freecode-surface",
    "conversation": "x-freecode-conversation",
    "conversationCreatedAt": "x-freecode-conversation-created-at",
    "accountTurn": "x-freecode-account-turn",
    "inferenceProgress": "x-freecode-inference-progress",
    "attention": "x-freecode-attention",
    "resumable": "x-freecode-resumable",
    "emberFallback": "x-freecode-ember-fallback-v1",
    "emberTurnId": "x-freecode-ember-turn-id",
    "modelFallback": "x-freecode-model-fallback",
    "neonStepRetry": "x-freecode-neon-step-retry",
    "slotLimits": "x-freecode-slot-limits-v2",
    "desktopFundedCatalog": "x-freecode-desktop-funded-catalog",
    "requestId": "x-freecode-request-id"
  },
  "flags": {
    "surface": "desktop",
    "inferenceProgress": "1",
    "attention": "watching",
    "resumable": "1",
    "emberFallback": "1",
    "desktopFundedCatalog": "1"
  },
  "conversationPrefix": "ses_freecode_chat_",
  "turnIdPrefix": "msg_",
  "deviceLabel": "Free Code",
  "deviceLabels": {
    "darwin": "Free Code on macOS",
    "win32": "Free Code on Windows",
    "linux": "Free Code on Linux"
  },
  "installation": {
    "dir": "freecode",
    "file": "installation.json",
    "prefix": "h1_",
    "pattern": "^h1_[a-f0-9]{64}$",
    "salt": "freecode:installation:"
  },
  "salts": {
    "machineFingerprint": "freecode:machine-fingerprint:v",
    "component": "freecode:machine-component:v"
  },
  "desktopImport": {
    "enabled": true,
    "localState": [
      "AppData",
      "Roaming",
      "freecode-desktop",
      "Local State"
    ],
    "session": [
      ".freecode",
      "native",
      "desktop",
      "session.json"
    ],
    "plaintextPrefix": "fcv3:"
  },
  "seedModels": {
    "free": {
      "name": "DeepSeek 4.1 Flash",
      "context": 200000,
      "output": 32768
    },
    "muse-ember": {
      "name": "Muse Ember 1.1",
      "context": 1000000,
      "output": 32768,
      "tag": "需海外网络"
    },
    "gemini-neon": {
      "name": "Gemini Helium",
      "context": 1048576,
      "output": 32768,
      "tag": "需海外网络"
    }
  },
  "usage": {
    "dailyName": "今日额度",
    "promotionSuffix": "",
    "promotionFallback": "额外额度"
  }
}
