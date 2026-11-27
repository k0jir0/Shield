//! Executable specification and evidence-replay contracts, not deployment authority.
mod catalog {
    include!("acceptance\\catalog.rs");

    #[cfg(feature = "acceptance")]
    mod live_contracts {
        macro_rules! register {
            ($($id:ident: $gate:ident, $layer:ident, $assertion:ident, $variants:tt, $extension:expr, $intent:literal;)+) => {
                $(#[test]
                fn $id() {
                    crate::evidence::verify_from_environment(stringify!($id))
                        .unwrap_or_else(|error| panic!("{}", shield::util::literal(&error)));
                })+
            };
        }
        super::with_cases!(register);
    }
}
#[path = "acceptance/checker_tests.rs"]
mod checker_tests;
#[path = "acceptance/evidence.rs"]
mod evidence;
