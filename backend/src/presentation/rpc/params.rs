use serde::Deserialize;

#[derive(Deserialize)]
pub struct ParamsForCreate<D> {
    pub data: D,
}

#[derive(Deserialize)]
pub struct ParamsForUpdate<D> {
    id: u64,
    pub data: D,
}

#[derive(Deserialize)]
pub struct ParamsIded {
    pub id: u64,
}
