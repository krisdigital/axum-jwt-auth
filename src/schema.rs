// @generated automatically by Diesel CLI.

diesel::table! {
    users (id) {
        id -> Integer,
        email -> Text,
        password -> Text,
        salt -> Text,
        refresh_token -> Nullable<Text>,
    }
}
