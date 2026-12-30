//! BIP-32 known-answer tests (Test Vectors 1-4 from the BIP-32 spec).
//!
//! Expected `xprv`/`xpub` strings are the official BIP-32 vectors (copied from
//! the vectors published with BIP-32 and carried in the `bip32` crate's
//! tests). The per-field expectations for Vector 1 (depth, parent fingerprint,
//! child number, chain code, private key, compressed public key) are decoded
//! from those official strings and checked independently.

use bip::{ChildNumber, XPrv, XPub};

struct Chain {
    steps: &'static [u32],
    xprv: &'static str,
    xpub: &'static str,
}

struct Vector {
    seed: &'static str,
    chains: &'static [Chain],
}

const VECTORS: &[Vector] = &[
    Vector {
        seed: "000102030405060708090a0b0c0d0e0f",
        chains: &[
            Chain {
                steps: &[],
                xprv: "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
                xpub: "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            },
            Chain {
                steps: &[0x80000000],
                xprv: "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
                xpub: "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
            },
            Chain {
                steps: &[0x80000000, 0x00000001],
                xprv: "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
                xpub: "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
            },
            Chain {
                steps: &[0x80000000, 0x00000001, 0x80000002],
                xprv: "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
                xpub: "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
            },
            Chain {
                steps: &[0x80000000, 0x00000001, 0x80000002, 0x00000002],
                xprv: "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
                xpub: "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
            },
            Chain {
                steps: &[0x80000000, 0x00000001, 0x80000002, 0x00000002, 0x3b9aca00],
                xprv: "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
                xpub: "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            },
        ],
    },
    Vector {
        seed: "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        chains: &[
            Chain {
                steps: &[],
                xprv: "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
                xpub: "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
            },
            Chain {
                steps: &[0x00000000],
                xprv: "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
                xpub: "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            },
            Chain {
                steps: &[0x00000000, 0xffffffff],
                xprv: "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
                xpub: "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            },
            Chain {
                steps: &[0x00000000, 0xffffffff, 0x00000001],
                xprv: "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
                xpub: "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
            },
            Chain {
                steps: &[0x00000000, 0xffffffff, 0x00000001, 0xfffffffe],
                xprv: "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
                xpub: "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            },
            Chain {
                steps: &[0x00000000, 0xffffffff, 0x00000001, 0xfffffffe, 0x00000002],
                xprv: "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
                xpub: "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            },
        ],
    },
    Vector {
        seed: "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        chains: &[
            Chain {
                steps: &[],
                xprv: "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
                xpub: "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
            },
            Chain {
                steps: &[0x80000000],
                xprv: "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
                xpub: "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
            },
        ],
    },
    Vector {
        seed: "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
        chains: &[
            Chain {
                steps: &[],
                xprv: "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
                xpub: "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa",
            },
            Chain {
                steps: &[0x80000000],
                xprv: "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
                xpub: "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m",
            },
            Chain {
                steps: &[0x80000000, 0x80000001],
                xprv: "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
                xpub: "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt",
            },
        ],
    },
];

struct FieldsV1 {
    steps: &'static [u32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: &'static str,
    private_key: &'static str,
    public_key: &'static str,
    xpub: &'static str,
}

const V1_FIELDS: &[FieldsV1] = &[
    FieldsV1 {
        steps: &[],
        depth: 0,
        parent_fingerprint: [0x00, 0x00, 0x00, 0x00],
        child_number: 0,
        chain_code: "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508",
        private_key: "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
        public_key: "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
        xpub: "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
    },
    FieldsV1 {
        steps: &[0x80000000],
        depth: 1,
        parent_fingerprint: [0x34, 0x42, 0x19, 0x3e],
        child_number: 2147483648,
        chain_code: "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141",
        private_key: "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
        public_key: "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56",
        xpub: "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
    },
    FieldsV1 {
        steps: &[0x80000000, 0x00000001],
        depth: 2,
        parent_fingerprint: [0x5c, 0x1b, 0xd6, 0x48],
        child_number: 1,
        chain_code: "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19",
        private_key: "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
        public_key: "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c",
        xpub: "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
    },
    FieldsV1 {
        steps: &[0x80000000, 0x00000001, 0x80000002],
        depth: 3,
        parent_fingerprint: [0xbe, 0xf5, 0xa2, 0xf9],
        child_number: 2147483650,
        chain_code: "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f",
        private_key: "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca",
        public_key: "0357bfe1e341d01c69fe5654309956cbea516822fba8a601743a012a7896ee8dc2",
        xpub: "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
    },
    FieldsV1 {
        steps: &[0x80000000, 0x00000001, 0x80000002, 0x00000002],
        depth: 4,
        parent_fingerprint: [0xee, 0x7a, 0xb9, 0x0c],
        child_number: 2,
        chain_code: "cfb71883f01676f587d023cc53a35bc7f88f724b1f8c2892ac1275ac822a3edd",
        private_key: "0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4",
        public_key: "02e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d29",
        xpub: "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
    },
    FieldsV1 {
        steps: &[0x80000000, 0x00000001, 0x80000002, 0x00000002, 0x3b9aca00],
        depth: 5,
        parent_fingerprint: [0xd8, 0x80, 0xd7, 0xd8],
        child_number: 1000000000,
        chain_code: "c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e",
        private_key: "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8",
        public_key: "022a471424da5e657499d1ff51cb43c47481a03b1e77f951fe64cec9f5a48f7011",
        xpub: "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
    },
];

fn derive(seed: &[u8], steps: &[u32]) -> XPrv {
    let mut key = XPrv::from_seed(seed).expect("test invariant");
    for raw in steps {
        key = key
            .derive_child(ChildNumber::from_raw(*raw))
            .expect("test invariant");
    }
    key
}

#[test]
fn vectors_match_official_xprv_and_xpub_strings() {
    for vector in VECTORS {
        let seed = hex::decode(vector.seed).expect("test invariant");
        for chain in vector.chains {
            let key = derive(&seed, chain.steps);
            assert_eq!(key.to_string(), chain.xprv);
            assert_eq!(key.to_public().to_string(), chain.xpub);

            // Serialized keys must parse back to the same string.
            let parsed: XPrv = chain.xprv.parse().expect("parse xprv");
            assert_eq!(parsed.to_string(), chain.xprv);
            let parsed_pub: XPub = chain.xpub.parse().expect("parse xpub");
            assert_eq!(parsed_pub.to_string(), chain.xpub);
            assert_eq!(parsed_pub, key.to_public());
        }
    }
}

#[test]
fn vector1_fields_match_the_official_encoding() {
    assert_eq!(V1_FIELDS.len(), VECTORS[0].chains.len());
    let seed = hex::decode(VECTORS[0].seed).expect("test invariant");
    for expected in V1_FIELDS {
        let key = derive(&seed, expected.steps);

        assert_eq!(key.depth(), expected.depth);
        assert_eq!(key.parent_fingerprint(), expected.parent_fingerprint);
        assert_eq!(key.child_number(), expected.child_number);
        assert_eq!(hex::encode(key.chain_code()), expected.chain_code);
        let private: [u8; 32] = key.private_key().to_bytes().into();
        assert_eq!(hex::encode(private), expected.private_key);
        assert_eq!(hex::encode(key.public_key()), expected.public_key);

        let public = key.to_public();
        assert_eq!(public.depth(), expected.depth);
        assert_eq!(public.parent_fingerprint(), expected.parent_fingerprint);
        assert_eq!(public.child_number(), expected.child_number);
        assert_eq!(hex::encode(public.chain_code()), expected.chain_code);
        assert_eq!(hex::encode(public.public_key()), expected.public_key);

        // CKDpub must agree with CKDpriv for every trailing normal step.
        if let Some((last, parent_steps)) = expected.steps.split_last() {
            if *last < 0x8000_0000 {
                let parent = derive(&seed, parent_steps).to_public();
                let child = parent
                    .derive_child(ChildNumber::from_raw(*last))
                    .expect("test invariant");
                assert_eq!(child, key.to_public());
                assert_eq!(child.to_string(), expected.xpub);
            }
        }
    }
}
