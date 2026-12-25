// ZaraX Zero-Dependency Browser & Node Cryptographic Module
//
// Mirrors src/core/nusa_tx.rs, src/core/auth.rs, and wallet-app/lib.mjs:
//   - BLAKE3 unkeyed 256-bit hash -> Bech32 "nusa1..." address derivation
//   - Domain-separated v4 ML-DSA Hybrid PQ address commitment ("nusa-addr:mldsa44:v4")
//   - WebCrypto Ed25519 signing (PKCS#8/SPKI, non-extractable unlocked key)
//   - WebCrypto PBKDF2 (SHA-256, 310k iterations) + AES-GCM-256 keystore
//   - Binary NusaTxV1 (v1) encoding & v2 module request signing (x-nusa-*)

export const DEFAULT_CHAIN_ID = 1313376900;
export const VERSION_ED25519 = 1;
export const PBKDF2_ITERATIONS = 310_000;
export const KEYSTORE_STORAGE_KEY = "nusa_web_keystore_v1";
// Batch 26: NEW keystores require >= 12 characters. Decrypting an
// existing keystore keeps accepting its original (possibly shorter,
// pre-batch-26) password so nobody is locked out of their funds;
// the minimum is enforced on encrypt/create/import-re-encrypt only.
export const MIN_KEYSTORE_PASSWORD_LENGTH = 12;

export function assertNewKeystorePassword(password) {
  if (typeof password !== "string" || password.length < MIN_KEYSTORE_PASSWORD_LENGTH) {
    throw new Error(
      `Password keystore baru harus minimal ${MIN_KEYSTORE_PASSWORD_LENGTH} karakter ` +
      "(keystore lama tetap bisa dibuka dengan password aslinya)",
    );
  }
}

const webCrypto = globalThis.crypto;
if (!webCrypto || !webCrypto.subtle || !webCrypto.getRandomValues) {
  throw new Error("WebCrypto API (crypto.subtle + getRandomValues) is required");
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// ---------------------------------------------------------------- Byte/Hex helpers

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex, label = "hex") {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`${label} must be even-length hexadecimal`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64, label = "base64") {
  const s = String(b64 ?? "").trim();
  if (!s) throw new Error(`${label} is empty`);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(s, "base64"));
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

// ---------------------------------------------------------------- BLAKE3 (pure JS)
// Spec-compliant unkeyed BLAKE3, byte-identical to Rust `blake3` crate & wallet-app/lib.mjs.

const IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const FLAG_CHUNK_START = 1;
const FLAG_CHUNK_END = 2;
const FLAG_PARENT = 4;
const FLAG_ROOT = 8;
const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const add = (...xs) => xs.reduce((a, b) => (a + b) >>> 0, 0);

function g(state, a, b, c, d, mx, my) {
  state[a] = add(state[a], state[b], mx);
  state[d] = rotr(state[d] ^ state[a], 16);
  state[c] = add(state[c], state[d]);
  state[b] = rotr(state[b] ^ state[c], 12);
  state[a] = add(state[a], state[b], my);
  state[d] = rotr(state[d] ^ state[a], 8);
  state[c] = add(state[c], state[d]);
  state[b] = rotr(state[b] ^ state[c], 7);
}

function roundFn(state, m) {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
  return state;
}

const permute = (m) => MSG_PERMUTATION.map((i) => m[i]);

function wordsFromBlock(block) {
  const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
  const words = new Array(16);
  for (let i = 0; i < 16; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function compress(cv, block, counter, blockLen, flags) {
  let m = wordsFromBlock(block);
  const state = [
    cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
    IV[0], IV[1], IV[2], IV[3],
    counter >>> 0, Math.floor(counter / 2 ** 32) >>> 0, blockLen, flags,
  ];
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m); m = permute(m);
  roundFn(state, m);
  const out = new Array(16);
  for (let i = 0; i < 8; i++) {
    out[i] = (state[i] ^ state[i + 8]) >>> 0;
    out[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return out;
}

class Output {
  constructor(cv, block, counter, blockLen, flags) {
    Object.assign(this, { cv, block, counter, blockLen, flags });
  }
  chainingValue() {
    return compress(this.cv, this.block, this.counter, this.blockLen, this.flags).slice(0, 8);
  }
  rootBytes(len) {
    const words = compress(this.cv, this.block, this.counter, this.blockLen, this.flags | FLAG_ROOT);
    const buf = new Uint8Array(64);
    const view = new DataView(buf.buffer);
    for (let i = 0; i < words.length; i++) {
      view.setUint32(i * 4, words[i], true);
    }
    return buf.subarray(0, len);
  }
}

class ChunkState {
  constructor(keyWords, chunkCounter, flags) {
    Object.assign(this, {
      cv: keyWords.slice(),
      chunkCounter,
      block: new Uint8Array(BLOCK_LEN),
      blockLen: 0,
      blocksCompressed: 0,
      flags,
    });
  }
  len() {
    return BLOCK_LEN * this.blocksCompressed + this.blockLen;
  }
  startFlag() {
    return this.blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
  }
  update(input) {
    let off = 0;
    while (off < input.length) {
      if (this.blockLen === BLOCK_LEN) {
        this.cv = compress(
          this.cv,
          this.block,
          this.chunkCounter,
          BLOCK_LEN,
          this.flags | this.startFlag(),
        ).slice(0, 8);
        this.blocksCompressed++;
        this.block.fill(0);
        this.blockLen = 0;
      }
      const take = Math.min(BLOCK_LEN - this.blockLen, input.length - off);
      this.block.set(input.subarray(off, off + take), this.blockLen);
      this.blockLen += take;
      off += take;
    }
  }
  output() {
    return new Output(
      this.cv,
      this.block,
      this.chunkCounter,
      this.blockLen,
      this.flags | this.startFlag() | FLAG_CHUNK_END,
    );
  }
}

function parentOutput(leftCv, rightCv, keyWords, flags) {
  const block = new Uint8Array(BLOCK_LEN);
  const view = new DataView(block.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, leftCv[i], true);
  for (let i = 0; i < 8; i++) view.setUint32((i + 8) * 4, rightCv[i], true);
  return new Output(keyWords, block, 0, BLOCK_LEN, FLAG_PARENT | flags);
}

export function blake3(inputBytes, outLen = 32) {
  const bytes = inputBytes instanceof Uint8Array
    ? inputBytes
    : new Uint8Array(inputBytes);
  const key = IV;
  let chunk = new ChunkState(key, 0, 0);
  const stack = [];
  let off = 0;

  while (off < bytes.length) {
    if (chunk.len() === CHUNK_LEN) {
      let cv = chunk.output().chainingValue();
      let totalChunks = chunk.chunkCounter + 1;
      while ((totalChunks & 1) === 0) {
        cv = parentOutput(stack.pop(), cv, key, 0).chainingValue();
        totalChunks >>>= 1;
      }
      stack.push(cv);
      chunk = new ChunkState(key, chunk.chunkCounter + 1, 0);
    }
    const take = Math.min(CHUNK_LEN - chunk.len(), bytes.length - off);
    chunk.update(bytes.subarray(off, off + take));
    off += take;
  }

  let output = chunk.output();
  while (stack.length > 0) {
    output = parentOutput(stack.pop(), output.chainingValue(), key, 0);
  }
  return output.rootBytes(outLen);
}

// ---------------------------------------------------------------- Bech32 (BIP-173)

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) {
      throw new Error("bech32: value out of range");
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error("bech32: non-zero padding");
  }
  return new Uint8Array(ret);
}

export function bech32Encode(hrp, dataBytes) {
  const words = Array.from(convertBits(dataBytes, 8, 5, true));
  const mod = polymod([...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return hrp + "1" + [...words, ...checksum].map((d) => BECH32_CHARSET[d]).join("");
}

export function bech32Decode(str) {
  const raw = String(str ?? "");
  if (raw.length < 8 || raw.length > 90) {
    throw new Error("bech32: invalid length (must be 8..90 chars)");
  }
  const lower = raw.toLowerCase();
  if (raw !== lower && raw !== raw.toUpperCase()) {
    throw new Error("bech32: mixed case");
  }
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) {
    throw new Error("bech32: invalid separator position");
  }
  const hrp = lower.slice(0, pos);
  const words = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const d = BECH32_CHARSET.indexOf(lower[i]);
    if (d === -1) throw new Error(`bech32: invalid character '${lower[i]}'`);
    words.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...words]) !== 1) {
    throw new Error("bech32: checksum mismatch");
  }
  return { hrp, bytes: convertBits(words.slice(0, -6), 5, 8, false) };
}

export function addressFromPubkey(pubkeyBytes) {
  const bytes = pubkeyBytes instanceof Uint8Array ? pubkeyBytes : new Uint8Array(pubkeyBytes);
  if (bytes.length !== 32) throw new Error("Ed25519 pubkey must be 32 bytes");
  return bech32Encode("nusa", blake3(bytes).subarray(0, 20));
}

export function addressFromHybridPubkeys(ed25519PubkeyBytes, pqPubkeyBytes) {
  const ed = ed25519PubkeyBytes instanceof Uint8Array
    ? ed25519PubkeyBytes
    : new Uint8Array(ed25519PubkeyBytes);
  const pq = pqPubkeyBytes instanceof Uint8Array
    ? pqPubkeyBytes
    : new Uint8Array(pqPubkeyBytes);
  if (ed.length !== 32) throw new Error("Ed25519 pubkey must be 32 bytes");
  if (pq.length !== 1312) throw new Error("ML-DSA-44 public key must be 1312 bytes");
  const preimage = concatBytes(textEncoder.encode("nusa-addr:mldsa44:v4"), ed, pq);
  return bech32Encode("nusa", blake3(preimage).subarray(0, 20));
}

export function addressToBytes(addr) {
  const { hrp, bytes } = bech32Decode(addr);
  if (hrp !== "nusa") throw new Error(`invalid address prefix: ${hrp} (expected nusa)`);
  if (bytes.length !== 20) throw new Error(`invalid address length: ${bytes.length} (expected 20)`);
  return bytes;
}

// ---------------------------------------------------------------- Ed25519 WebCrypto

const PKCS8_ED25519_PREFIX = hexToBytes("302e020100300506032b657004220420");

export function generateWalletSeed() {
  const seed = new Uint8Array(32);
  webCrypto.getRandomValues(seed);
  return seed;
}

export async function keypairFromSeed(seedBytes) {
  const seed = seedBytes instanceof Uint8Array ? seedBytes : new Uint8Array(seedBytes);
  if (seed.length !== 32) {
    throw new Error("Ed25519 seed must be exactly 32 bytes");
  }
  const pkcs8 = concatBytes(PKCS8_ED25519_PREFIX, seed);
  let privateKey;
  let extractableTempKey;
  try {
    // Non-extractable key retained for browser signing; extractable temp key
    // used once only to derive the SPKI public key bytes if needed.
    extractableTempKey = await webCrypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      true,
      ["sign"],
    );
    privateKey = await webCrypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"],
    );
    const jwk = await webCrypto.subtle.exportKey("jwk", extractableTempKey);
    const publicKeyBytes = base64UrlToBytes(jwk.x);
    if (publicKeyBytes.length !== 32) {
      throw new Error("Failed to derive 32-byte Ed25519 public key");
    }
    return {
      privateKey,
      publicKeyBytes,
      publicKeyHex: "0x" + bytesToHex(publicKeyBytes),
      address: addressFromPubkey(publicKeyBytes),
    };
  } finally {
    pkcs8.fill(0);
    extractableTempKey = null;
  }
}

function base64UrlToBytes(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
  return base64ToBytes(b64, "base64url");
}

export async function signBytes(keypair, messageBytes) {
  const data = messageBytes instanceof Uint8Array
    ? messageBytes
    : textEncoder.encode(String(messageBytes));
  const sig = await webCrypto.subtle.sign({ name: "Ed25519" }, keypair.privateKey, data);
  return new Uint8Array(sig);
}

// ---------------------------------------------------------------- BIP39 Mnemonic & SLIP-0010 (m/44'/1313376900'/account'/0')
// Mirrors wallet-app/lib.mjs 100% using WebCrypto SHA-256 / PBKDF2-SHA512 / HMAC-SHA512.

export const NUSA_DERIVATION_COIN_TYPE = DEFAULT_CHAIN_ID; // 1313376900

export function nusaDerivationPath(account = 0) {
  return `m/44'/${NUSA_DERIVATION_COIN_TYPE}'/${account}'/0'`;
}

export const BIP39_WORDLIST = Object.freeze((
  "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo"
).split(" "));

const BIP39_INDEX = new Map(BIP39_WORDLIST.map((w, i) => [w, i]));

export function normalizeMnemonic(mnemonic) {
  const text = Array.isArray(mnemonic) ? mnemonic.join(" ") : String(mnemonic ?? "");
  const normalized = text.normalize("NFKD").toLowerCase().trim().replace(/\s+/g, " ");
  return normalized === "" ? [] : normalized.split(" ");
}

export async function entropyToMnemonic(entropy) {
  const ent = entropy instanceof Uint8Array ? entropy : new Uint8Array(entropy);
  if (![16, 20, 24, 28, 32].includes(ent.length)) {
    throw new Error("BIP39 entropy must be 16, 20, 24, 28 or 32 bytes");
  }
  const checksumBits = (ent.length * 8) / 32;
  const hash = new Uint8Array(await webCrypto.subtle.digest("SHA-256", ent));
  let bits = BigInt("0x" + bytesToHex(ent));
  bits = (bits << BigInt(checksumBits)) | BigInt(hash[0] >> (8 - checksumBits));
  const wordCount = (ent.length * 8 + checksumBits) / 11;
  const words = [];
  for (let i = wordCount - 1; i >= 0; i--) {
    words[i] = BIP39_WORDLIST[Number((bits >> BigInt(11 * (wordCount - 1 - i))) & 0x7ffn)];
  }
  return words.join(" ");
}

export async function generateMnemonic(wordCount = 24) {
  if (wordCount !== 12 && wordCount !== 24) {
    throw new Error("generateMnemonic supports 12 or 24 words");
  }
  const entropy = new Uint8Array(wordCount === 12 ? 16 : 32);
  webCrypto.getRandomValues(entropy);
  try {
    return await entropyToMnemonic(entropy);
  } finally {
    entropy.fill(0);
  }
}

export async function mnemonicToEntropy(mnemonic) {
  const words = normalizeMnemonic(mnemonic);
  if (![12, 15, 18, 21, 24].includes(words.length)) {
    throw new Error(`Invalid seed phrase: expected 12 or 24 words (got ${words.length})`);
  }
  let bits = 0n;
  for (let i = 0; i < words.length; i++) {
    const index = BIP39_INDEX.get(words[i]);
    if (index === undefined) {
      throw new Error(`Invalid seed phrase: word #${i + 1} (${words[i]}) is not in BIP39 wordlist`);
    }
    bits = (bits << 11n) | BigInt(index);
  }
  const checksumBits = (words.length * 11) / 33;
  const entropyBits = words.length * 11 - checksumBits;
  const entropyValue = bits >> BigInt(checksumBits);
  const givenChecksum = Number(bits & ((1n << BigInt(checksumBits)) - 1n));
  const hex = entropyValue.toString(16).padStart(entropyBits / 4, "0");
  const entropy = hexToBytes(hex, "entropy");
  const hash = new Uint8Array(await webCrypto.subtle.digest("SHA-256", entropy));
  const expectedChecksum = hash[0] >> (8 - checksumBits);
  if (givenChecksum !== expectedChecksum) {
    entropy.fill(0);
    throw new Error("Invalid seed phrase: BIP39 checksum mismatch");
  }
  return entropy;
}

export async function mnemonicToSeed(mnemonic, passphrase = "") {
  const words = normalizeMnemonic(mnemonic);
  const entropy = await mnemonicToEntropy(words);
  entropy.fill(0);

  const mnemonicBytes = textEncoder.encode(words.join(" ").normalize("NFKD"));
  const saltBytes = textEncoder.encode(("mnemonic" + String(passphrase ?? "")).normalize("NFKD"));
  try {
    const baseKey = await webCrypto.subtle.importKey(
      "raw",
      mnemonicBytes,
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const derived = await webCrypto.subtle.deriveBits(
      { name: "PBKDF2", salt: saltBytes, iterations: 2048, hash: "SHA-512" },
      baseKey,
      512,
    );
    return new Uint8Array(derived);
  } finally {
    mnemonicBytes.fill(0);
    saltBytes.fill(0);
  }
}

async function hmacSha512(keyBytes, dataBytes) {
  const key = await webCrypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"],
  );
  const sig = await webCrypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(sig);
}

export async function ed25519SeedFromBip39Seed(bip39Seed, account = 0) {
  if (!(bip39Seed instanceof Uint8Array) || bip39Seed.length !== 64) {
    throw new Error("BIP39 seed must be 64 bytes");
  }
  if (!Number.isInteger(account) || account < 0 || account >= 2 ** 31) {
    throw new Error("Account index must be an integer in [0, 2^31)");
  }
  let node = await hmacSha512(textEncoder.encode("ed25519 seed"), bip39Seed);
  for (const index of [44, NUSA_DERIVATION_COIN_TYPE, account, 0]) {
    const indexBuf = new Uint8Array(4);
    new DataView(indexBuf.buffer).setUint32(0, (index + 2 ** 31) >>> 0, false);
    const payload = concatBytes(new Uint8Array([0]), node.subarray(0, 32), indexBuf);
    const nextNode = await hmacSha512(node.subarray(32), payload);
    node.fill(0);
    payload.fill(0);
    node = nextNode;
  }
  const seed = new Uint8Array(node.subarray(0, 32));
  node.fill(0);
  return seed;
}

export async function seedFromMnemonic(mnemonic, { passphrase = "", account = 0 } = {}) {
  const bip39Seed = await mnemonicToSeed(mnemonic, passphrase);
  try {
    return await ed25519SeedFromBip39Seed(bip39Seed, account);
  } finally {
    bip39Seed.fill(0);
  }
}

export async function importWalletFromMnemonic(
  mnemonic,
  keystorePassword,
  { passphrase = "", account = 0, pqPubkeyHex = "" } = {},
) {
  const seed = await seedFromMnemonic(mnemonic, { passphrase, account });
  try {
    const keystore = await encryptKeystore(seed, keystorePassword, pqPubkeyHex ? { pqPubkeyHex } : {});
    const keypair = await decryptKeystore(keystore, keystorePassword);
    return { keystore, keypair };
  } finally {
    seed.fill(0);
  }
}

export async function importWalletFromSeedHex(seedHex, keystorePassword, { pqPubkeyHex = "" } = {}) {
  const clean = String(seedHex ?? "").trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Raw private key must be exactly 64 hex characters (32-byte Ed25519 seed)");
  }
  const seed = hexToBytes(clean, "private_key");
  try {
    const keystore = await encryptKeystore(seed, keystorePassword, pqPubkeyHex ? { pqPubkeyHex } : {});
    const keypair = await decryptKeystore(keystore, keystorePassword);
    return { keystore, keypair };
  } finally {
    seed.fill(0);
  }
}

// ---------------------------------------------------------------- Encrypted Browser Keystore (PBKDF2 + AES-GCM)

async function deriveAesKey(password, salt, usages, iterations = PBKDF2_ITERATIONS, hash = "SHA-256") {
  // Non-empty only here: encryptKeystore enforces the >= 12 rule for
  // new keystores, decryptKeystore must accept legacy passwords.
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Password must be a non-empty string");
  }
  const baseKey = await webCrypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return webCrypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export async function encryptKeystore(seedBytes, password, meta = {}) {
  assertNewKeystorePassword(password);
  const seed = seedBytes instanceof Uint8Array ? seedBytes : new Uint8Array(seedBytes);
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");

  const kp = await keypairFromSeed(seed);
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  webCrypto.getRandomValues(salt);
  webCrypto.getRandomValues(iv);

  const pqAad = meta.pqPubkeyHex ? "|ml-dsa-44|0x" + bytesToHex(hexToBytes(meta.pqPubkeyHex, "pqPubkeyHex")) : "";
  const aad = textEncoder.encode(`${kp.address}|${kp.publicKeyHex}${pqAad}`);
  const aesKey = await deriveAesKey(password, salt, ["encrypt"]);
  const cipherBuf = await webCrypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    seed,
  );

  let pqPubkeyHex = "";
  let hybridAddress = "";
  if (meta.pqPubkeyHex) {
    const pqBytes = hexToBytes(meta.pqPubkeyHex, "pqPubkeyHex");
    pqPubkeyHex = "0x" + bytesToHex(pqBytes);
    hybridAddress = addressFromHybridPubkeys(kp.publicKeyBytes, pqBytes);
  }

  return {
    version: 1,
    format: "nusa-web-keystore-v1",
    address: kp.address,
    pubkey: kp.publicKeyHex,
    ...(pqPubkeyHex ? { pq_scheme: "ml-dsa-44", pq_pubkey: pqPubkeyHex, hybrid_address: hybridAddress } : {}),
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: PBKDF2_ITERATIONS,
      salt: bytesToHex(salt),
    },
    cipher: {
      name: "AES-GCM",
      iv: bytesToHex(iv),
      ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
    },
    created_at: new Date().toISOString(),
  };
}

/**
 * Create a NEW wallet from a fresh 24-word BIP39 mnemonic
 * (batch 26). Previously creation used a random seed with NO
 * recovery phrase at all — losing the browser keystore or its
 * password meant losing the wallet. The mnemonic is returned
 * exactly once for the show-and-confirm warning flow in app.js;
 * it is never stored in the keystore or localStorage. Recovery:
 * importWalletFromMnemonic(mnemonic, newPassword) at account 0
 * with no BIP39 passphrase derives the same address.
 */
export async function createEncryptedWallet(password, meta = {}) {
  // Validate BEFORE generating/showing a phrase: a rejected
  // password must never leave a displayed-but-unsaved mnemonic.
  assertNewKeystorePassword(password);
  const mnemonic = await generateMnemonic(24);
  const { keystore, keypair } = await importWalletFromMnemonic(
    mnemonic,
    password,
    meta.pqPubkeyHex ? { pqPubkeyHex: meta.pqPubkeyHex } : {},
  );
  return { keystore, keypair, mnemonic };
}

export async function decryptKeystore(keystore, password) {
  if (!keystore || keystore.format !== "nusa-web-keystore-v1" || keystore.version !== 1) {
    throw new Error("Unsupported keystore format (expected nusa-web-keystore-v1)");
  }
  const { kdf, cipher } = keystore;
  if (!kdf || kdf.name !== "PBKDF2" || !Number.isInteger(kdf.iterations) || kdf.iterations < 10_000 || kdf.iterations > 5_000_000) {
    throw new Error("Invalid PBKDF2 parameters in keystore");
  }
  const kdfHash = kdf.hash || "SHA-256";
  if (!["SHA-256", "SHA-384", "SHA-512"].includes(kdfHash)) {
    throw new Error("Unsupported PBKDF2 hash in keystore");
  }
  if (!cipher || cipher.name !== "AES-GCM") {
    throw new Error("Invalid AES-GCM parameters in keystore");
  }
  const salt = hexToBytes(kdf.salt, "kdf.salt");
  const iv = hexToBytes(cipher.iv, "cipher.iv");
  if (salt.length < 16 || iv.length !== 12) {
    throw new Error("Invalid salt or IV length in keystore");
  }
  const ciphertext = base64ToBytes(cipher.ciphertext, "cipher.ciphertext");
  const pqAad = keystore.pq_scheme === "ml-dsa-44" && keystore.pq_pubkey ? "|ml-dsa-44|" + String(keystore.pq_pubkey).toLowerCase() : "";
  const aad = textEncoder.encode(`${keystore.address}|${String(keystore.pubkey || "").toLowerCase()}${pqAad}`);
  const aesKey = await deriveAesKey(password, salt, ["decrypt"], kdf.iterations, kdfHash);

  let plainSeed;
  try {
    const decBuf = await webCrypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      aesKey,
      ciphertext,
    );
    plainSeed = new Uint8Array(decBuf);
  } catch {
    throw new Error("Wrong password or corrupted/tampered keystore (AES-GCM authentication failed)");
  }

  try {
    const kp = await keypairFromSeed(plainSeed);
    if (kp.address !== keystore.address || kp.publicKeyHex !== String(keystore.pubkey).toLowerCase()) {
      throw new Error("Decrypted key does not match keystore address/pubkey");
    }
    let hybridAddress = "";
    let pqPubkeyHex = "";
    if (keystore.pq_scheme === "ml-dsa-44" && keystore.pq_pubkey) {
      const pqBytes = hexToBytes(keystore.pq_pubkey, "pq_pubkey");
      pqPubkeyHex = "0x" + bytesToHex(pqBytes);
      hybridAddress = addressFromHybridPubkeys(kp.publicKeyBytes, pqBytes);
      if (keystore.hybrid_address !== hybridAddress) throw new Error("ML-DSA hybrid address mismatch");
    }
    return {
      ...kp,
      pqPubkeyHex,
      hybridAddress,
    };
  } finally {
    if (plainSeed) plainSeed.fill(0);
  }
}

// ---------------------------------------------------------------- Transactions & Module Auth v2

function u128be(value, label) {
  const v = BigInt(value);
  if (v < 0n || v >= (1n << 128n)) {
    throw new Error(`${label} out of u128 range`);
  }
  const buf = new Uint8Array(16);
  let x = v;
  for (let i = 15; i >= 0; i--) {
    buf[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return buf;
}

export async function buildSignedTx(
  keypair,
  { to, amount, fee = 1n, sequence, memo = "", chainId = DEFAULT_CHAIN_ID },
) {
  const memoBuf = memo instanceof Uint8Array ? memo : textEncoder.encode(String(memo));
  if (memoBuf.length > 0xffff) {
    throw new Error("memo too long (max 65535 bytes)");
  }
  const head = new Uint8Array(1 + 4 + 8);
  const headView = new DataView(head.buffer);
  head[0] = VERSION_ED25519;
  headView.setUint32(1, chainId >>> 0, false);
  headView.setBigUint64(5, BigInt(sequence), false);

  const memoLen = new Uint8Array(2);
  new DataView(memoLen.buffer).setUint16(0, memoBuf.length, false);

  const unsigned = concatBytes(
    head,
    u128be(fee, "fee"),
    u128be(amount, "amount"),
    addressToBytes(to),
    keypair.publicKeyBytes,
    memoLen,
    memoBuf,
  );
  const hash = blake3(unsigned);
  const signature = await signBytes(keypair, hash);
  const signed = concatBytes(unsigned, signature);
  return {
    from: keypair.address,
    to,
    amount: BigInt(amount).toString(),
    fee: BigInt(fee).toString(),
    sequence: Number(sequence),
    chainId: chainId >>> 0,
    hash: "0x" + bytesToHex(hash),
    raw: "0x" + bytesToHex(signed),
  };
}

export async function sha256Hex(text) {
  const digest = await webCrypto.subtle.digest("SHA-256", textEncoder.encode(String(text)));
  return bytesToHex(new Uint8Array(digest));
}

export async function canonicalModulePayload(
  method,
  path,
  bodyString,
  nonce,
  timestamp,
  chainId = DEFAULT_CHAIN_ID,
) {
  const bodyHash = await sha256Hex(bodyString);
  return `nusa-signed-request:v2\n${chainId >>> 0}\n${String(method).toUpperCase()}\n${path}\n${bodyHash}\n${nonce}\n${timestamp}`;
}

export async function signedModuleHeaders(
  keypair,
  path,
  bodyString,
  nonce,
  timestamp,
  opts = {},
) {
  const chainId = (opts.chainId ?? DEFAULT_CHAIN_ID) >>> 0;
  const method = String(opts.method ?? "POST").toUpperCase();
  const payload = await canonicalModulePayload(method, path, bodyString, nonce, timestamp, chainId);
  const signature = await signBytes(keypair, textEncoder.encode(payload));
  return {
    "x-nusa-signer": keypair.address,
    "x-nusa-pubkey": keypair.publicKeyHex,
    "x-nusa-nonce": String(nonce),
    "x-nusa-timestamp": String(timestamp),
    "x-nusa-chain-id": String(chainId),
    "x-nusa-signature": "0x" + bytesToHex(signature),
  };
}

// ---------------------------------------------------------------- Decimal Formatting (Exact BigInt)

export function parseDecimalUnits(input, decimals) {
  const clean = String(input ?? "").trim();
  if (!/^\d+(\.\d+)?$/.test(clean)) {
    throw new Error("Invalid decimal amount");
  }
  const [wholePart, fracPart = ""] = clean.split(".");
  if (fracPart.length > decimals) {
    throw new Error(`Too many decimal places (max ${decimals})`);
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  return BigInt(wholePart) * (10n ** BigInt(decimals)) + BigInt(paddedFrac || "0");
}

export function formatDecimalUnits(raw, decimals, maxDisplayDecimals = 6) {
  const v = BigInt(raw ?? 0);
  if (v === 0n) return "0";
  const base = 10n ** BigInt(decimals);
  const whole = v / base;
  const frac = v % base;
  if (frac === 0n) return whole.toLocaleString("en-US");
  const fracStr = frac.toString().padStart(decimals, "0").slice(0, maxDisplayDecimals).replace(/0+$/, "");
  return fracStr ? `${whole.toLocaleString("en-US")}.${fracStr}` : whole.toLocaleString("en-US");
}
