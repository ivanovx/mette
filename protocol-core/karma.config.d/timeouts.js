// RandomizedConversationTest runs far longer than the 2 s Mocha allows a browser test by default.
config.set({
    client: { mocha: { timeout: 300000 } },
    browserNoActivityTimeout: 300000,
});
