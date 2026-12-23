# Changelog

## [0.5.0]

Adds NIP-CASH's private transport and wallet protocols, remote signers, a reconnecting relay pool, and NIP-29 groups, HTTP bridges and rate limits for relays. Before upgrading from 0.4.0, back up relay databases (the store upgrade is one way) and spend cash bills minted by a 0.4.0 Hub, which the new client refuses.

### Added

#### Keys, signing and encryption

- Adds `keys`: `Signer` and `Sealer`, the interfaces nmilat's signing and encrypting APIs accept, and `Secret`, an in-memory key that `Zero` wipes. (ac6baed)
- Adds `nip46/bunker`, NIP-46 signing over relays: `Dial`, `NewPairing`, `Resume` and `ResumeOffline` for clients, and `NewServer` with a `Policy` per request for signers. (#85, d71b71b)
- Adds NIP-46 auth challenges tied to their request: `bunker.ClientOptions.OnAuthChallenge`, `bunker.WithAuthHandler` and, for a server policy, `Call.SendAuthURL`. (795dde1)
- Adds `nipLS`, signing through a local signer on a unix socket, and `nip46/signeruri.Dial`, which opens a signer from a `bunker://`, `bunker+unix://` or `unix://` URI or a socket path. (#83, #203)
- Adds `nip44_message_keys` to `nipLS` and `nip46/bunker`, with `nip44.MessageKeys` and `OpenWithKeys`, so a signer can share the keys to one payload and no other. A policy sees the method as both an encrypt and a decrypt. (#207, #220)
- Adds byte and key-object variants that keep secrets out of strings: `nip01.Event.SignWithKey`, `nip04.EncryptShared`/`DecryptShared`, `nip19.ParseSecretKey`, `nip44.ConversationKey`, `nip49.EncryptKey`/`DecryptKey`, and the `...With` event builders and parsers of `nip46` and `nip47`. (33e16f9, 53e98f9, 10da5bf, 50598ac, 5585d1f, ac6baed, 50dc455)
- Adds the receiving half of NIP-59 (`Unwrap`, `UnwrapWithKey`, `ParseRumor`), sealing through a signer (`Seal`, `WrapSeal`), wraps under a kept key (`WrapWithKey`, `WrapSealWith`), wrap expiration, and `Prove`/`VerifyProof` to show one seal to a third party. (#196, #207, 81edf60, e1746da)
- Adds `nip49.Parse`, which checks an ncryptsec's structure and parameters without the password. (bc94bc1)
- Adds `nip42.SignAuthEvent`, `VerifyAuthEvent` and `ValidateAuthEventAt`, for AUTH through a signer or with an explicit clock. (1e4ae9e)
- Adds `nipOA.Sign`, `KeySigner` and `RemoteSigner`, which sign an owner attestation with a local or remote key, and `nipLS.AttestationMethod`, which serves it. (2050438, c778531)
- Adds key helpers to `utils` (`GeneratePrivateKey`, `GenerateSecretKey`, `ParsePrivateKey`, `ParsePrivateKeyHex`, `PublicKeyHex`, `IsValidPublicKey`) and `nip19.ParsePublicKey`, which reads an npub, nprofile or hex key. (33e16f9, #141, #91)

#### Relay client (`relay/client`)

- Adds `SharedPool`: one reconnecting connection per relay shared by `Publish`, `Subscribe` and `Fetch`, with resumed and de-duplicated subscriptions, per-relay outcomes and `Health`. `FetchWithReport` tells "nothing found" from "no relay answered". (56bfefb, 8cb03d5)
- Adds `SharedPoolConfig.IdleTimeout`, `MaxRelays` and `Pinned`, which bound the relays a pool keeps when peers choose them. (73dc849)
- Adds `Pool`, one subscription held open on several relays, with AUTH, paged sync, optional resync and de-duplication. (#87, #91)
- Adds NIP-42 AUTH to connections (`ConnectionConfig.Signer`, `SigningKeyHex`, `Connection.AuthState`) and one-shot reads that authenticate (`ReadEventsFromRelayWithAuth`, `ReadEventsFromRelayWithSigner`). (#59, #61, #87)
- Adds `ReadAllEventsFromRelay`, which pages a query to its end without skipping events that share a second. (#87)
- Adds `ConnectionConfig.TLSClientConfig` and `Dial` (`DialOptions`: headers, a custom dialer and `Control`, which can refuse a resolved address such as an internal one). (09098c9, 95c809d)
- Adds to `NWCClient` payment notifications (`Notifications`), `Done`, `CallWithOptions` and options for the key, TLS, dialer, clock and answer wait. `PoolNWCClient` runs the same calls over a `SharedPool`. (#116, #188, #220, c772dd4, 9031975)
- Adds `ErrNotSent` and `ErrMaybeSent` to a failed wallet or remote-signer call. Look a payment up before repeating it after `ErrMaybeSent`: the wallet may have paid. (#PRNUM)

#### Relay engine (`relay`)

- Adds NIP-29 group hosting, managed through `SessionHandler.Groups()`: members and roles, invites, pins, subgroups, and private, closed, restricted and hidden groups. Import `nip29/relayreg` to validate and advertise it, and set `nip11.url` so members can authenticate. (#38, #56, #70, #72, #100)
- Adds NIP-29 host controls: `WithGroupsModerationPolicy`, `SetAuthorizer`, `SetGrantCeiling`, `SetRelayAdmins`, `SetPendingJoins`, `SetModerationLog` and `SetMemberNotices`. (#101, #104, #105, #231, #242, #247)
- Adds an HTTP bridge signed with NIP-98 and under the WebSocket's access rules: `NewQueryHandler` (`POST /query`), `NewCountHandler` (`POST /count`) and `NewEventsHandler` (`POST /events`). Pass `WithEventsGroups` to apply group rules to `/events`. (#50, #51, #231, #245)
- Adds `nip86`, the Relay Management API: `NewHandler` serves a `Router` of methods to `AllowedPubkeys` or keys your `Authorize` admits. (#43, #229)
- Adds `relay/ratelimit`, opt-in limits per pubkey and per IP for events, reads, the HTTP bridge, Blossom and open connections (`WithRateLimiter`, `WithEventsRateLimiter`). (#237)
- Adds embedder hooks: `WithRequestHandler` (answer a REQ yourself), `SessionConfig.EventPolicy` and `WithEventsPolicy` (refuse any event), `Reject` (choose a validator's refusal prefix) and `WithInviteRequestAuthorizer` (decide who gets a NIP-43 invite). (#106, #111, #204, #241)
- Adds `WithRecipientOnlyKinds`, which serves a kind only to its authenticated `p` recipients, and `WithRelayAuthoredKinds`, kinds only the relay's key may publish. (#204, #231)
- Adds `WithPresenceQueryKind`: `POST /query` answers which authors are online. (#231)
- Adds `Observer` and `StoreObserver`, metrics hooks for sessions, messages, rejections, latency and store batches. (#131)
- Adds NIP-85 user assertions (`SessionConfig.EnableProfileStats`), relay-signed followers, zaps and rank for a pubkey, with the same data from `EventStore.GetProfileStats`. Requires the social index. (#165, #167)
- Adds `EventStore.Counts`, exact counts per kind and of authors, and `RelayDiscovery` with `PublishSelfSigned` to publish the relay's NIP-66 kind 30166. (#167)
- Adds `EventStore.IndexStatus`, `RebuildIndex`, `CatchUpIndex` and `WithEventStoreIndexMaintenance` to watch and run index maintenance, and durable change feeds (`WithEventStoreFeeds`, `FeedChanges`, `AckFeed`). (#173)
- Adds `nipB7/server`, a Blossom blob server storing in a directory or S3-compatible storage, which serves blobs so they cannot run as scripts on your origin. (#231, #240, #245)
- Adds `config.Configure`, which sets your own search scoring weights, including the new `search.social` ones. (#164, #165)
- Adds `examples/` with runnable relay embeddings. (#50)

#### Cash (`nipcash`, `nipcw` and related)

- Adds `nipcash/transport`, NIP-CASH's private transport: many requests in one padded, encrypted envelope, with a proof per item and a node-signed Hub announcement. (#39, #189)
- Adds batch calls to `nipcash/client` (`RedeemMany`, `StatusMany`, `TransferMany`, `ConsolidateMany`), which hide how many bills you act on and when. `ItemOutcome.SafeToResend` says which items may be sent again. (#43)
- Adds crash-safe calls: every spend carries a `request_id` and is written to your `client.Journal` before it is sent, and `Recover`, `Replace` and the `Lookup...` methods settle one whose answer was lost. (#187, #190, #191)
- Adds `ConnectCashHub` and `HubClient`, which check a Hub's signed `cashhub1` string and mint over it. (#183, #191)
- Adds on-chain withdrawals (`QuoteWithdraw`, `Withdraw`, `LookupWithdraw`, `CancelWithdraw`, `WatchPayout`), with the Hub's quote and receipt verified. (#197)
- Adds `WithExpectedMinter`, which refuses a bill from another Hub, and `WithPowBudget`, which caps the proof of work mined for a relay. (#191, #220)
- Adds Pre-Authorisation grants (proposed in NIP-CASH): `transport.BuildGrant` and `nipcash.BySigningGrant` delegate one method to another key. (#249)
- Adds `nipCO` and `nipCO/client`, Cash Orders: buy a bill from a Hub over Lightning or on-chain. (#195)
- Adds `nipCP`, Cash Pocket: a wallet's bills and pending calls, gift-wrapped to its own key on relays, with a ready-made `Journal`. (#196, #201)
- Adds `nipCZ`, Cash Zaps: zaps paid with a cash token, with the client, wallet and relay checks. (#194)
- Adds `nipcash/listing`, Hub offers, recommendations and reports, and `niplsp`, a Lightning Service Provider's signed announcement. (#198, #199)
- Adds to `nipcw/client` `LookupJoin`, `DeleteWallet`, rotation notifications and `WalletGuard`, and to `nipcw` the checks a Hub needs, such as `VerifyJoinProof`, `VerifyMemberRequest` and `ResolveFollowSet`. (#192, #213)
- Adds Hub-side helpers to `nipcash` and `transport` for claim proofs, deadlines, lookups and signing (`VerifyClaimProof`, `ClassifyEnvelope`, `DecideLookup`, `SignToken`). (#184, #186, #187, #189)
- Adds `nipcash/conformance`, a test suite any Hub can run, and `vectors` with `cmd/export-vectors`, shared test vectors for other implementations. (#182, #205)
- Adds the Circle Wallet Hub's terms, receive budgets, rotation notifications and new error codes to `nip47`. (#146, #159, #188)

#### Protocol packages

- Adds `nip29` (groups), `nip53` (live streams and rooms), `nip71` (video), `nipA0` (voice messages) and `nip70` (protected events). (#38, #43)
- Adds `nippf`, NIP-PF Poll Forms: forms, responses, results, tallies, private delivery and NIP-88 poll extras. (be6b906, #232)
- Adds `huddle/room`, `huddle/wire` and `huddle/wsaudio`, which relay Opus audio between peers without decoding it. (#38, #43)
- Adds builders for replies (`nip10`), reposts (`nip18`), reactions (`nip25`) and deletions (`nip09`), and follow and list edits that keep every other item (`nip02`, `nip51`). (#207)
- Adds recipient, subject and reply tags, `ParseChatMessage` and DM relay lists to `nip17`. (#207)
- Adds to `nip98` `Sign` and `NewAuthHeader`, `Verify` with allowlists, body binding, expected URL and strict parsing, replay protection (`NewSeenIDs`), and `SignEvent`/`VerifyEvent` for requests outside HTTP. (#43, #116, 95d49f3, 81d4184, 5415288, b763d88)
- Adds `nip57/bolt11`, a BOLT11 reader and writer that checks signatures, features and network. (24a9419)
- Adds LNURL-pay helpers to `utils` (`FetchPayResponse`, `RequestPayInvoice`, `PayResponse.CheckInvoice`) with typed failures (`ErrLNURLUnreachable`, `LNURLError`), and `ResolveNip05`. (#116, 5b4deaa)
- Adds the memo, currency, timestamp and expiry to `nip57.Invoice`. (#116, #210)
- Adds `nipIC.NewIdentityConnection` and `Evaluate`, which link a user to attestations and judge them, and `nipAZ.ResolveIdentity` and `SweepAllowed`. (#185, #193)
- Adds to `nip01` `Event.Serialize`, `LatestVersion` (the winning version of a replaceable event), `WithMinPowDifficulty` and `SubscriptionFilter.MatchIgnoringTimestamps`. (#39, #87, 021b2a5)
- Adds `utils.NormalizeRelayURL` and `SameRelayURL`. (407e4b8)
- Adds `icon` and `banner` to `nip11.Metadata`, and `Relays` and `Perms` to `nip46.NostrconnectSchema`, whose `Relay` is deprecated. (#42, #106, #132)
- Adds `Raw`, the event's JSON as received, to `wire.EventPacket`, `wire.AuthPacket` and `wire.EventSubscriptionResponse`. (ace52db)

### Changed

#### Breaking: build

- Requires Go 1.26.12. (#89, #161, #254, #PRNUM)

#### Breaking: relay storage and behavior

- Rebuilds the store's indexes the first time 0.5.0 opens a database. The upgrade is one way, so copy the database first. (#37)
- Turns the zap index off by default: open the store with `WithEventStoreIndexes(DerivedIndexes{Zaps: true, Social: true})` to use zap rankings and profile stats. Calls that need a missing index return `ErrIndexDisabled`. (#171)
- Replaces the `top-zapped`/`get_top_zapped` cache action with `zap-ranking`, which ranks each coin separately and skips invalid, duplicate and self-zaps. Use `WithSessionZaps` instead of `WithSessionTopZapped`, `WithSessionCacheConfig` and `SessionConfig.EnableTopZapped`/`DefaultCacheWindow`/`DefaultCacheLimit`. (#165, #167)
- Enforces NIP-70: an event tagged `["-"]` is accepted only from its author, authenticated on that connection. NIP-43 join and leave requests carry the tag, so clients must AUTH before joining. (#43)
- Treats kinds 9000-9022 as NIP-29 group commands instead of storing them, even without `nip29/relayreg`, so any client that may publish can create a group. Refuse those kinds with `SessionConfig.EventPolicy` if you don't want groups. (#56, #106)
- Sends the NIP-42 AUTH challenge on every connection, not only when `auth_required` is on. (#65)
- Refuses unauthenticated clients with `auth-required:` instead of `restricted:`, so a client that matches on the prefix must handle both. (#74)

#### Breaking: relay API

- Removes `EventStore.GetTopZapped`, `IndexZap`, `ReindexZaps`, `ClearZapIndex`, `ZapStats` and `CacheActionTopZap`. Use `ZapRanking`, `TopZapped`, `RebuildIndex` and `ClearIndex`. (#167, #173)
- Replaces `search.Service`, `ServiceImpl`, `ReadOnlyService`, `Indexer`, `Backend` and their constructors with two small interfaces, `search.Searcher` and `search.Writer`. `NewSessionHandler` and `NewSessionContext` take a `Searcher`. (#173)
- Stops indexing profiles for search as events arrive: create a `NewSearchIndexer(store, writer)` and call `Run`, which also catches up after a restart or an engine outage. (#173, #179)
- Changes `NewProfileVerificationWorker` to take a `VerificationConfig` instead of a search service, and removes its `QueueJob` (use `VerifyNow`) and `ProfileMetrics.LastVerifiedAt`. (#164, #173)
- Removes `config.CacheConfig`, `SearchConfig.Cache`, `VerificationConfig.DefaultPredefinedBonus` and their YAML keys. Set the re-check interval with `SessionConfig.Verification.TTL`. (#164)
- Removes `ranking.IsValidNip05Format` and `IsValidLud16Format`; use `utils.ParseIdentifier`. (#164)
- Moves `ReadEventsFromStore` from `relay/client` to `relay`, so clients no longer pull in the database. (#91)
- Changes `migrations.Migration`'s `Up` and `Down` to take a `*bbolt.DB` instead of a `*bbolt.Tx`; a migration opens its own transactions and must be safe to run again. (#37)

#### Breaking: relay client and protocol packages

- Ends a `relay/client` connection on a message over 2 MiB with `ErrMessageTooLarge`, and turns compression off. Raise `ConnectionConfig.MaxMessageBytes` or set `EnableCompression` if you need them. (4047aaa)
- Changes `NewNWCClient` to refuse a pairing whose secret is not a valid key. (c772dd4)
- Changes `nip57.ValidateZapReceipt` to return `ErrMissingDescriptionHash`, not `ErrDescriptionHashMismatch`, for an invoice without a description hash. Relays should call the lenient `ValidateZapReceiptForRelay` and `ValidateZapRequestForRelay`. (#35)
- Corrects the string `nip26` signs to NIP-26's `nostr:delegation:...`, so tokens issued by 0.4.0 no longer verify. Issue them again. (#74)
- Changes `nip49.Encrypt` to NIP-49's real layout, which 0.4.0 cannot read. `Decrypt` still opens old ncryptsecs but is deprecated, and `DecryptKey` refuses them, so re-encrypt stored keys. (5585d1f)
- Changes `SubscriptionFilter.Match` to compare a `#x` filter with a tag's first value only, as NIP-01 defines, not with relay hints or markers. (d49cd5a)
- Refuses secret keys of zero or at or above the curve order everywhere, with `utils.ErrInvalidPrivateKey`. (#141)
- Changes `nip44.Encrypt` to refuse an empty plaintext and to use NIP-44's extended length prefix from 65536 bytes on. (#139)
- Adds trailing options to `nip47.NewRequestEvent`, `nip59.Wrap`, `NewNWCClient` and `relay.CheckSelfAuthored`. Ordinary calls compile unchanged; code that stores these functions in a typed variable does not. (#188, #196, #220, #231)
- Makes `wire.EventPacket`, `wire.AuthPacket`, `nip46.NostrconnectSchema`, `nip47.CircleWalletInfo` and `relay.PotentialEvent` no longer comparable with `==`. (ace52db, #42, #188, #50)

#### Breaking: identities and alt-zaps (`nipIC`, `nipAZ`)

- Changes `nipIC.NewConnectionKey` and `nipAZ.Connection` to return an error and accept only the canonical user id of x and discord (the numeric id), email and dns. Keys 0.4.0 derived from a handle or a mixed-case address differ; for other platforms use `ConnectionKeyFromAttested`. (#185)
- Changes `nipIC.NewAttestation` to add a 90-day expiration by default and to refuse a non-canonical user id, and the parsers and `nconnection` codec to refuse duplicate, malformed or missing fields. (#185)
- Refuses the platform name `nostr`, and email and dns ids when Go links Unicode tables other than 15.0.0 (`nipIC.ErrUnicodeVersion`; Go 1.27 does). (#220)
- Moves `nipAZ` to kinds 9520 (request), 9521 (receipt) and 9523 (on behalf); kinds 5520, 5521 and 5523 are no longer read. (#114)
- Removes `nipAZ`'s kind 5522 direct payment: `NewAltZapDirectPaymentRequest`, `AltZapDirectPaymentParams`, `KindAltZapDirectPayment`, `ErrDirectPaymentHasRecipient` and `AltZapRequest.Bolt11`. (#114)
- Changes `nipAZ.ValidateAltZapRequest` to take a `ServerPolicy` and `ValidateAltZapReceipt` a `ReceiptPolicy`; both also return the parsed event. (#193)
- Enforces NIP-AZ's sender, chain, amount and settlement rules, so events 0.4.0 accepted may be refused: a 9520 must not carry `P`, a 9523 carries exactly one, and `bitcoin` means mainnet invoices only. (#116, #193, #220)

#### Breaking: cash (`nipcash`, `nipcash/client`)

- Changes the NIP-CASH wire format, so clients and Hubs must upgrade together. `cash_redeem`, `cash_transfer`, `cash_consolidate` and `cash_status` travel only over the private transport. (#43, #189, #190)
- Refuses bills without a new-format mint signature: `client.Connect` returns `ErrBillUnverified` for every token minted by 0.4.0, signed or not. Spend them before upgrading, or have the Hub issue new ones. (#43, #184, #220)
- Changes `client.Connect` to take only a cash token, not a pairing URI, and to dial nothing until the first call. (#196, #220)
- Requires signed `cashhub1` strings: 0.4.0 strings no longer decode, so Hubs must issue new ones. `CashHubConnection` renames `WalletPubkey` to `Pubkey` and `RelayURLs` to `Relays`, and adds the Hub identity, signature and chain. (#183)
- Changes `CashTransfer` and `CashConsolidate` to take a `Journal` and a device id, and `TransferFromSourcesParams` and `RekeyCashSliceParams` to carry them; a call without a journal is refused. (#191)
- Requires `RequestID` in `MintCashParams`, `CashTransferParams` and `CashConsolidateParams`; create one with `NewRequestID`. (#190)
- Removes `Client.MintCash`; mint with `ConnectCashHub` and `HubClient.MintCash`. `MintCashResult` no longer has `PairingURI`. (#190, #191)
- Replaces `Client.ListRecipients`, `ListRecipientsResult` and `MethodListRecipients` with `CashStatus`, `CashStatusResult` and `MethodCashStatus` (`cash_status` on the wire). (#39, #43, #190)
- Changes `Client.CheckClaim` to take a `Credential` before the token, and `CheckClaimResult` to `Row`, `Claimable`, `Reason` and `MinterXOnly`. Read amounts, fees and expiry from `Row`. (#190)
- Removes `Anyone` and `RecipientResult.CashSecret`: the caller now creates the secret with `NewCashTarget`, which also returns an error, and passes the target to `Send`. (#190)
- Changes `RekeyCashSliceParams` to require `NewTarget`, so you can save the new secret before the call. (#43)
- Changes `nipcash.ConnectionKey`, `ResolvedConnectionKey`, `BySigningConnectionKey` and `CashTransferResult.RecipientToken` to also return an error; `BySigningConnectionKey` takes only the key and the attestation. (#185, #190)
- Changes `ExpiresAt` in mint, consolidate and status results to the `Expiry` type, where absent, null and 0 all mean never, and `MintCashRequest.Expiry` to an `int64`. (#190)
- Removes `MintSignature` from the mint, transfer, consolidate, re-key and transfer-from-sources params, since every bill is now signed, and replaces `MintPayload` with `MintPayloadV1`. (#43, #184)
- Removes `MatchClaim`, `MatchClaimAuto`, `NoLocalIdentity`, `ByProof` and `ErrWrongCredentialForTarget`; use `OwnRow` and `Claimable`. (#43, #190)
- Refuses tokens and connection strings with no usable relay, mixed case or a bech32m checksum; `Encode` also refuses an unsigned token. (#43, #183, #206)

#### Breaking: circle wallets (`nipcw`, `nip47`)

- Changes joining a circle to a connection key the member generates and a private request, so Hubs must implement the new join. `Client.Join` with a `JoinJournal` replaces `CreateCircleWallet`. (#127, #192)
- Requires signed `circlehub1` strings, which `client.Connect` now takes with `Options` instead of a pairing URI. `CircleHubConnection` renames `WalletPubkey` to `Pubkey` and `RelayURLs` to `Relays`. (#192)
- Removes `CreateCircleWalletParams.Request` and `ParseResult` (use `Prepare`) and `CreateCircleWalletResponse.PairingURI`, and makes `CreateCircleWalletRequest.Expiry` and `CreateCircleWalletResponse.FeesPpm` a `uint64`. (#192)
- Renames `nip47.CircleWalletInfo.AvailableMloki` to `AvailableMillis`, and `available_mloki` to `available_millis` on the wire. (#43)

#### Other changes

- Answers a NIP-45 COUNT of only `kinds` exactly from counters, and marks a count that stopped at its limit `"approximate": true`. (#167)
- Limits concurrent store scans to twice the CPU count and answers `error: relay busy` after 10 seconds, so reads cannot starve writes. Tune with `WithEventStoreMaxConcurrentScans`, `WithEventStoreScanSlotWait` and `WithSessionStoreReplyTimeout`. (#78, #81)
- Wakes live subscriptions when a write commits instead of polling every 50 ms, and delivers events without decoding them again. (#50, #81)
- Checks a profile's NIP-05, lightning address and picture only when one changes, expires or is due a retry, with a rate limit per host, and also checks `lud06`. (#164, #165)
- Adds followers and received zaps to a profile's search score when the social index is on. (#165)
- Logs client disconnects, AUTH and rejected events at debug level, so clients cannot flood a relay's log. (#148, #153)

### Fixed

#### Security

- Fixes `NWCClient` accepting a response signed by any key, which let anyone on the relay forge a payment result. (#138)
- Fixes COUNT and NEG-OPEN ignoring `auth_required`, and NEG-OPEN ignoring `membership_required`, which leaked counts and event ids to clients a REQ refused. (#74, #247)
- Fixes NIP-42 AUTH accepting an empty `relay` tag on a relay with no configured URL. The tag now matches by host, port and path, so AUTH also works behind a TLS proxy. (#254)
- Fixes one relay being able to exhaust a client's memory with an unlimited or highly compressed message. (4047aaa)
- Fixes a panic in `nip04.Decrypt` on a malformed ciphertext, and a panic in a profile check stopping the whole relay. (#144, #166)
- Fixes `nip49` running scrypt at whatever cost an ncryptsec asks for; costs above `DefaultMaxLogN` are refused first. (5585d1f)
- Fixes `nip47.ParsePairingURI` quoting the connection secret in its error for a malformed URI. (50dc455)
- Fixes the relay fetching NIP-05 and lightning addresses that name an IP address. (#164, #165)
- Fixes `nip59.Wrap` putting the real send time on seals and wraps; both are now randomized into the past. (#39)
- Fixes `nip98.VerifyAuthHeader` reading a header of any size; it refuses one over 16 KiB. (0d612d6)
- Checks the proof-of-work floor before the signature, so a flood of events without work costs the relay less. (#39)
- Updates Go to 1.26.12 and `golang.org/x/net` to 0.65.0 for their security fixes, and gorilla/websocket for its weak mask keys (GO-2026-6278). (#89, #161, #254, #PRNUM)

#### Relay engine

- Fixes a filter's `limit` returning the oldest events instead of the newest. (#37)
- Fixes `#h=1` matching nothing once a longer value such as `h=10` is stored. (#37)
- Fixes filters with several tag names taking seconds, and a REQ failing when a matching event was deleted during its scan. (#177)
- Fixes reads starving under many open subscriptions. (#81)
- Fixes events left without an OK, and one bad event failing its whole batch. (#78)
- Fixes NIP-77 sync of events that share a timestamp, and splits large diffs into messages other relays accept. (#37, #169)
- Fixes the relay rejecting about 73% of real zap receipts: it now enforces only NIP-57's MUST rules. (#35)
- Fixes a redundant CLOSE ending the whole session, and malformed `ids` or `authors` being answered `error:` instead of `invalid:`. (#65, #166)
- Fixes NIP-50 results coming back newest first instead of best match first. (#155)
- Fixes profiles shown as unverified when their domain has a long TLD or their server was briefly down, and non-Latin names scored as gibberish. (#164)
- Fixes a deletion request (kind 5) not being served back once applied. (#220)
- Fixes data races when connections open at the same time. (#75, #162)
- Fixes NIP-43 joins and removals not reaching a member's open connections or the published member list. (#74)
- Fixes a REQ naming kind 28935 beside other kinds being answered only with an invite, and expired invites never being removed. (#241, #245)
- Fixes an unknown cache action streaming the whole store; it is now refused as `invalid:`. (#167)
- Fixes NIP-05 lookups answering from partial results when the store is busy; they now return 503. (#81)

#### Events, clients and payments

- Fixes the id of an event with no tags, or with U+2028 or U+2029 in a tag, which other clients rejected. (#43, #142)
- Fixes `nip01.Event` encoding nil tags as `null`, and `SubscriptionFilter` losing its tag filters when marshalled by value. (3f51a07, #206)
- Fixes `NWCClient` using only the pairing's first relay: it now tries every relay and moves on when one stays silent or closes. (#43, #220)
- Fixes `NewConnection` ignoring the caller's context during the handshake. (#74)
- Fixes `relay/client` dropping messages, such as a payment result, that arrived just before the connection ended. (#PRNUM)
- Fixes events holding many `<`, `>` or `&` growing past a client's read limit: relays and clients now send these characters unescaped. (#PRNUM)
- Fixes `nip46.ParseNostrconnect` rejecting valid URIs and dropping `perms` and all relays but the first. (#42)
- Fixes `nip98` treating an anti-replay `nonce` tag as proof of work. (#51)
- Fixes the BOLT11 decoder in `nip57` overflowing on a huge amount and accepting an invoice with two payment hashes. (#140, #220)
- Fixes the swapped `have=` and `want=` values in `nip57`'s description-hash error. (#35)
- Fixes `utils.GetLud16URL` using https for an `.onion` lightning address. (5b4deaa)
- Fixes `nipAZ.NewAltZapOnBehalfRequest` building events that never verified. (#116)
- Fixes `CashConsolidate` returning a still-encrypted token as if it were usable when it could not be decrypted. (#121)
- Fixes `nipcash` builders accepting requests the spec forbids, such as an empty mint or duplicate sources, and panicking on a nil transfer target. (#125)
- Fixes `VerifyProvenance` checking every token under the Flokicoin signing prefix; a `satscash1` token is now checked under lnd's. (#121)

## [0.4.0]

NIP-CASH's bearer mode becomes cash mode; this release needs lokihub
0.5.0-rc.6 or later.

### Breaking

- Renames NIP-CASH's bearer mode to cash mode on the wire (`identity_type:
  "cash"`, `cash_secret`). Existing tokens are unaffected. ([#32](https://github.com/ohstr/nmilat/pull/32))
- Renames the Go API to match (`CashTarget`, `CashSecret`, `IsCash`,
  `SplitCashSliceString`, `RekeyCashSlice`, …), with no deprecated aliases.
  ([#32](https://github.com/ohstr/nmilat/pull/32))

## [0.3.2]

A fix for a relay that could freeze.

### Fixed

- Fixes the relay freezing until restarted when a write had to grow the
  database while a REQ was sending. ([#29](https://github.com/ohstr/nmilat/pull/29))

### Changed

- Removes debug logging from busy relay paths. ([#29](https://github.com/ohstr/nmilat/pull/29))

## [0.3.1]

A zap invoice helper and a consolidate fix.

### Added

- Adds `nip57.RequestZapInvoice`, which resolves a LUD-16 address and fetches
  a zap invoice in one call. ([#28](https://github.com/ohstr/nmilat/pull/28))
- Exports `utils.ParsePayMetadataChains` and `utils.FetchLud16PayResponse`.
  ([#28](https://github.com/ohstr/nmilat/pull/28))

### Changed

- Adds an optional `Content` to `nip57.ZapRequestParams`. ([#28](https://github.com/ohstr/nmilat/pull/28))

### Fixed

- Fixes `CashConsolidateParams.ParseResult` failing after a successful merge
  when the new wallet's token arrives unencrypted. ([#28](https://github.com/ohstr/nmilat/pull/28))

## [0.3.0]

Git collaboration over Nostr, and cash-slice lifecycle helpers.

### Added

- Adds `nip34` for git collaboration (repositories, patches, pull requests,
  issues, statuses) and `nip22` for comments. ([#23](https://github.com/ohstr/nmilat/pull/23))
- Adds `utils.FormatATag`. ([#23](https://github.com/ohstr/nmilat/pull/23))
- Adds `ResolvedConnectionKey`, `SplitBearerSliceString`, `CheckClaim` and
  `IsPubkeyTarget` to `nipcash`. ([#22](https://github.com/ohstr/nmilat/pull/22))
- Adds `RekeyBearerSlice`, `TransferFromSources` and `PartialProgressError` to
  `nipcash/client`. ([#22](https://github.com/ohstr/nmilat/pull/22))
- Adds `GetInfoResult.CircleWallet` and `FeeSkimMloki`, which were dropped on
  unmarshal. ([#21](https://github.com/ohstr/nmilat/pull/21))

### Changed

- Accepts a bearer or connection-key target in `cash_consolidate`, and renames
  `ErrConsolidateTargetNotPubkey` to `ErrConsolidateTargetInvalid`. ([#22](https://github.com/ohstr/nmilat/pull/22))

### Fixed

- Fixes `TransferFromSources` reusing a stale client, which failed every
  multi-source transfer. ([#22](https://github.com/ohstr/nmilat/pull/22))

## [0.2.9]

Fixes for stalled delivery and corrupted events.

### Fixed

- Defaults `DataWriteTimeout` to 30s, so one slow reader can't stall every
  subscription on its connection, and logs slow writes. ([#19](https://github.com/ohstr/nmilat/pull/19))
- Fixes `FindEventBytes` serving corrupted event JSON under load. ([#19](https://github.com/ohstr/nmilat/pull/19))

## [0.2.8]

Hub connection strings and NWC fixes.

### Added

- Adds `cashhub1…` and `circlehub1…` encodings for a Hub's connection, with an
  optional label. ([#16](https://github.com/ohstr/nmilat/pull/16))
- Adds `nip47.ParseResponseEventWithFallback` and
  `relay/client.SubscriptionClosedError`. ([#14](https://github.com/ohstr/nmilat/pull/14))

### Fixed

- Fixes `NWCClient` misreading untagged NIP-44 responses as NIP-04. ([#14](https://github.com/ohstr/nmilat/pull/14))
- Fixes a burst on one kind starving the other kinds in a live subscription.
  ([#15](https://github.com/ohstr/nmilat/pull/15))

## [0.2.7]

Identity Connection, NIP-CASH and NIP-CW, and a Go 1.26.8 minimum.

### Changed

- Requires Go 1.26.8, which clears several standard-library CVEs. ([#7](https://github.com/ohstr/nmilat/pull/7))
- Changes `nipAZ` to take an `Identity` instead of raw strings, sign
  internally, and require the on-behalf sender. This breaks existing callers.
  ([#4](https://github.com/ohstr/nmilat/pull/4))

### Added

- Adds `nipIC` for NIP-IC: attestations, identity connections, the npv1
  challenge and `nconnection` encoding. ([#4](https://github.com/ohstr/nmilat/pull/4))
- Adds `nipcash` and `nipcash/client` for NIP-CASH cash tokens. ([#9](https://github.com/ohstr/nmilat/pull/9))
- Adds `nipcw` and `nipcw/client` for NIP-CW circle wallets. ([#9](https://github.com/ohstr/nmilat/pull/9))

### Fixed

- Stops `NewAltZapReceipt` re-deriving `p`/`P` tags from the embedded
  request. ([#4](https://github.com/ohstr/nmilat/pull/4))
- Sizes `nipIC.NewChallenge`'s entropy to 16 bytes. ([#4](https://github.com/ohstr/nmilat/pull/4))
- Returns an error when the delete path fails to update the expiration index.
  ([#7](https://github.com/ohstr/nmilat/pull/7))
- Accepts an event whose PoW tag overclaims its difficulty unless `StrictPow`
  is on. ([#10](https://github.com/ohstr/nmilat/pull/10))

## [0.2.6]

AltZap moves to its own package.

### Changed

- Moves AltZap from `nip57` to `nipAZ`. This breaks imports of
  `nip57.AltZap*`. ([#2](https://github.com/ohstr/nmilat/pull/2))

### Added

- Lets `AltZapReceiptParams` set the receipt's `r`/`R`/`a`/`e` tags directly.
  ([#2](https://github.com/ohstr/nmilat/pull/2))

## [0.2.5]

A goroutine leak fix.

### Fixed

- Fixes `relay/client.Connection` leaking a goroutine when nobody reads its
  errors. ([#1](https://github.com/ohstr/nmilat/pull/1))

## [0.2.4]

Full Blossom support.

### Added

- Expands `nipB7` to the full Blossom protocol (BUD-01 through BUD-12). ([b479e6d](https://github.com/ohstr/nmilat/commit/b479e6d))
- Adds `nipB7/client`, an HTTP client for Blossom servers. ([b479e6d](https://github.com/ohstr/nmilat/commit/b479e6d))

### Removed

- Removes the unused `nip11.DelegationConfig`. ([781d85b](https://github.com/ohstr/nmilat/commit/781d85b))

## [0.2.3]

NIP-43 membership, agent auth and owner attestation.

### Added

- Adds NIP-43 membership: join, leave and invites, and a
  `membership_required` gate. ([5d29cc2](https://github.com/ohstr/nmilat/commit/5d29cc2))
- Adds `nipOA` for NIP-OA owner attestations. ([d102626](https://github.com/ohstr/nmilat/commit/d102626))
- Adds `nipAA` for NIP-AA agent auth, with virtual membership for agent keys.
  ([f315db9](https://github.com/ohstr/nmilat/commit/f315db9))
- Lets one connection hold several authenticated pubkeys. ([c50bdae](https://github.com/ohstr/nmilat/commit/c50bdae))
- Adds `relay.RegisterLetteredNIP` for NIPs such as B0 and B7. ([154c1b2](https://github.com/ohstr/nmilat/commit/154c1b2))

### Fixed

- Advertises lettered NIPs as strings in NIP-11. ([154c1b2](https://github.com/ohstr/nmilat/commit/154c1b2))
- Fixes `EventStore.Close` racing in-flight tasks, NIP-42 checking the event's
  own relay tag, PoW thresholds, disabled search, and the reader ignoring
  cancellation. ([6d69bb2](https://github.com/ohstr/nmilat/commit/6d69bb2))

## [0.2.2]

The first public release.

### Added

- Adds `nip01` and 28 NIPs, an embeddable bbolt-backed relay engine, a relay
  client and profile search. ([14592fa](https://github.com/ohstr/nmilat/commit/14592fa))
