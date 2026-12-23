use std::time::Duration;

use libwebauthn::ops::webauthn::{
    GetAssertionRequest, GetAssertionResponse, MakeCredentialRequest,
    MakeCredentialsRequestExtensions, ResidentKeyRequirement, UserVerificationRequirement,
};
use libwebauthn::proto::ctap2::preflight::{ctap2_preflight, ctap2_preflight_with_appid};
use libwebauthn::proto::ctap2::{
    Ctap2CredentialType, Ctap2PublicKeyCredentialDescriptor, Ctap2PublicKeyCredentialRpEntity,
    Ctap2PublicKeyCredentialType, Ctap2PublicKeyCredentialUserEntity,
};
use libwebauthn::proto::CtapError;
use libwebauthn::transport::hid::channel::HidChannel;
use libwebauthn::transport::hid::HidError;
use libwebauthn::transport::{Channel, ChannelSettings, Device};
use libwebauthn::webauthn::{WebAuthn, WebAuthnError};
use libwebauthn::UvUpdate;
use libwebauthn_tests::virt::get_virtual_device;
use rand::{thread_rng, Rng};
use serde_bytes::ByteBuf;
use test_log::test;
use tokio::sync::broadcast::Receiver;

const TIMEOUT: Duration = Duration::from_secs(10);

async fn expected_uv_updates(mut state_recv: Receiver<UvUpdate>, expected_updates: &[UvUpdate]) {
    for expected_update in expected_updates {
        let update = state_recv
            .recv()
            .await
            .expect("Failed to receive UV update");
        assert_eq!(expected_update, &update);
    }
}

async fn make_credential_call(
    channel: &mut HidChannel<'_>,
    user_id: &[u8],
    exclude_list: Option<Vec<Ctap2PublicKeyCredentialDescriptor>>,
) -> Result<(Ctap2PublicKeyCredentialDescriptor, [u8; 32]), WebAuthnError<HidError>> {
    make_credential_call_with_rp(channel, user_id, exclude_list, "example.org").await
}

async fn make_credential_call_with_rp(
    channel: &mut HidChannel<'_>,
    user_id: &[u8],
    exclude_list: Option<Vec<Ctap2PublicKeyCredentialDescriptor>>,
    rp_id: &str,
) -> Result<(Ctap2PublicKeyCredentialDescriptor, [u8; 32]), WebAuthnError<HidError>> {
    let make_credentials_request = make_credential_request(user_id, exclude_list, rp_id);
    let response = channel
        .webauthn_make_credential(&make_credentials_request)
        .await;
    response.map(|x| {
        let challenge = make_credentials_request.challenge.try_into().unwrap();
        ((&x.authenticator_data).try_into().unwrap(), challenge)
    })
}

fn make_credential_request(
    user_id: &[u8],
    exclude_list: Option<Vec<Ctap2PublicKeyCredentialDescriptor>>,
    rp_id: &str,
) -> MakeCredentialRequest {
    let challenge: [u8; 32] = thread_rng().gen();
    MakeCredentialRequest {
        hints: vec![],
        authenticator_attachment: None,
        origin: rp_id.to_owned(),
        challenge: Vec::from(challenge),
        relying_party: Ctap2PublicKeyCredentialRpEntity::new(rp_id, rp_id),
        user: Ctap2PublicKeyCredentialUserEntity::new(user_id, "mario.rossi", "Mario Rossi"),
        resident_key: Some(ResidentKeyRequirement::Discouraged),
        user_verification: UserVerificationRequirement::Preferred,
        algorithms: vec![Ctap2CredentialType::default()],
        attestation: None,
        attestation_formats: vec![],
        exclude: exclude_list,
        extensions: None,
        timeout: TIMEOUT,
        top_origin: None,
    }
}

async fn get_assertion_call(
    channel: &mut HidChannel<'_>,
    allow_list: Vec<Ctap2PublicKeyCredentialDescriptor>,
) -> Result<GetAssertionResponse, WebAuthnError<HidError>> {
    let challenge: [u8; 32] = thread_rng().gen();
    let get_assertion = GetAssertionRequest {
        hints: vec![],
        origin: "example.org".to_owned(),
        relying_party_id: "example.org".to_owned(),
        challenge: Vec::from(challenge),
        allow: allow_list,
        user_verification: UserVerificationRequirement::Discouraged,
        extensions: None,
        timeout: TIMEOUT,
        top_origin: None,
    };

    channel.webauthn_get_assertion(&get_assertion).await
}

fn create_credential(id: &[u8]) -> Ctap2PublicKeyCredentialDescriptor {
    Ctap2PublicKeyCredentialDescriptor {
        r#type: Ctap2PublicKeyCredentialType::PublicKey,
        id: ByteBuf::from(id),
        transports: None,
    }
}

#[test(tokio::test)]
async fn preflight_no_exclude_list() {
    // Make credential with exclude_list: None. Should do nothing in preflight and return a credential
    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();
    let hash: [u8; 32] = thread_rng().gen();
    let filtered_list = ctap2_preflight(&mut channel, &[], &hash, "example.org")
        .await
        .expect("preflight failed");
    assert!(filtered_list.is_empty());

    let res = make_credential_call(&mut channel, &user_id, None).await;

    expected_uv_updates(state_recv, &[UvUpdate::PresenceRequired]).await;

    assert!(res.is_ok());
}

#[test(tokio::test)]
async fn preflight_nonsense_exclude_list() {
    // Make credential with nonsense exclude_list. Should remove everything in preflight and return a credential

    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();

    let exclude_list = vec![
        create_credential(&[9, 8, 7, 6, 5, 4, 3, 2, 1]),
        create_credential(&[8, 7, 6, 5, 4, 3, 2, 1, 9]),
        create_credential(&[7, 6, 5, 4, 3, 2, 1, 9, 8]),
    ];

    let hash: [u8; 32] = thread_rng().gen();
    let filtered_list = ctap2_preflight(&mut channel, &exclude_list, &hash, "example.org")
        .await
        .expect("preflight failed");
    assert!(filtered_list.is_empty());

    let res = make_credential_call(&mut channel, &user_id, Some(exclude_list)).await;

    expected_uv_updates(state_recv, &[UvUpdate::PresenceRequired]).await;

    assert!(res.is_ok());
}

#[test(tokio::test)]
async fn preflight_mixed_exclude_list() {
    // Make credential with a mixed exclude_list that contains 2 real ones. Should remove the two fake ones in preflight and return an error

    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();

    let res = make_credential_call(&mut channel, &user_id, None).await;
    let (first_credential, _) = res.expect("Failed to register first credential");

    let res = make_credential_call(&mut channel, &user_id, None).await;
    let (second_credential, hash) = res.expect("Failed to register second credential");

    let exclude_list = vec![
        create_credential(&[9, 8, 7, 6, 5, 4, 3, 2, 1]),
        first_credential.clone(),
        create_credential(&[8, 7, 6, 5, 4, 3, 2, 1, 9]),
        second_credential.clone(),
        create_credential(&[7, 6, 5, 4, 3, 2, 1, 9, 8]),
    ];

    let filtered_list = ctap2_preflight(&mut channel, &exclude_list, &hash, "example.org")
        .await
        .expect("preflight failed");
    assert_eq!(filtered_list.len(), 2);
    assert_eq!(filtered_list[0].id, first_credential.id);
    assert_eq!(filtered_list[1].id, second_credential.id);

    let res = make_credential_call(&mut channel, &user_id, Some(exclude_list)).await;
    assert!(matches!(
        res,
        Err(WebAuthnError::Ctap(CtapError::CredentialExcluded))
    ));

    expected_uv_updates(
        state_recv,
        &[
            UvUpdate::PresenceRequired,
            UvUpdate::PresenceRequired,
            UvUpdate::PresenceRequired,
        ],
    )
    .await;
}

#[test(tokio::test)]
async fn preflight_no_allow_list() {
    // Get assertion with allow_list: None. Should do nothing in preflight and return an error OR credentials, if a discoverable credential for example.org is present on the device

    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();
    let res = make_credential_call(&mut channel, &user_id, None).await;
    let (_credential, hash) = res.expect("Failed to register first credential");

    let filtered_list = ctap2_preflight(&mut channel, &[], &hash, "example.org")
        .await
        .expect("preflight failed");
    assert!(filtered_list.is_empty());

    let allow_list = Vec::new();
    let res = get_assertion_call(&mut channel, allow_list).await;
    assert!(matches!(
        res,
        Err(WebAuthnError::Ctap(CtapError::NoCredentials))
    ));

    expected_uv_updates(
        state_recv,
        &[UvUpdate::PresenceRequired, UvUpdate::PresenceRequired],
    )
    .await;
}

#[test(tokio::test)]
async fn preflight_nonsense_allow_list() {
    // Get assertion with nonsense allow_list. Should remove everything in preflight and return an error, AND run a dummy request to provoke a touch

    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();
    let res = make_credential_call(&mut channel, &user_id, None).await;
    let (_credential, hash) = res.expect("Failed to register first credential");

    let allow_list = vec![
        create_credential(&[9, 8, 7, 6, 5, 4, 3, 2, 1]),
        create_credential(&[8, 7, 6, 5, 4, 3, 2, 1, 9]),
        create_credential(&[7, 6, 5, 4, 3, 2, 1, 9, 8]),
    ];

    let filtered_list = ctap2_preflight(&mut channel, &allow_list, &hash, "example.org")
        .await
        .expect("preflight failed");
    assert!(filtered_list.is_empty());

    let res = get_assertion_call(&mut channel, allow_list).await;
    assert!(matches!(
        res,
        Err(WebAuthnError::Ctap(CtapError::NoCredentials))
    ));

    expected_uv_updates(
        state_recv,
        &[UvUpdate::PresenceRequired, UvUpdate::PresenceRequired],
    )
    .await;
}

#[test(tokio::test)]
async fn preflight_with_appid_exclude_finds_legacy_credential() {
    // Register a credential under a "legacy" relying party id (standing
    // in for a U2F AppID), then run preflight against a different rpId
    // while passing the legacy rpId as `appid_exclude`. The credential
    // should be detected, matching WebAuthn L3 §10.1.2 semantics.
    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();
    let _state_recv = channel.get_ux_update_receiver();

    // First, register the legacy credential.
    let (legacy_credential, _) =
        make_credential_call_with_rp(&mut channel, &user_id, None, "legacy.example.org")
            .await
            .expect("Failed to register legacy credential");

    // Preflight under "example.org" without appid_exclude: legacy
    // credential is not detected.
    let hash: [u8; 32] = thread_rng().gen();
    let filtered_no_appid = ctap2_preflight_with_appid(
        &mut channel,
        std::slice::from_ref(&legacy_credential),
        &hash,
        "example.org",
        None,
    )
    .await
    .expect("preflight failed");
    assert!(
        filtered_no_appid.is_empty(),
        "Without appid_exclude, the legacy credential should not be detected"
    );

    // Preflight again, this time providing the legacy rpId as
    // appid_exclude. The credential must be detected.
    let filtered_with_appid = ctap2_preflight_with_appid(
        &mut channel,
        std::slice::from_ref(&legacy_credential),
        &hash,
        "example.org",
        Some("legacy.example.org"),
    )
    .await
    .expect("preflight failed");
    assert_eq!(
        filtered_with_appid.len(),
        1,
        "With appid_exclude set, the legacy credential should be detected"
    );
    assert_eq!(filtered_with_appid[0].id, legacy_credential.id);
}

#[test(tokio::test)]
async fn make_credential_appid_exclude_refuses_legacy_credential() {
    // WebAuthn L3 §10.1.2: an authenticator that holds an excluded credential
    // under the legacy AppID must not be registered again.
    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();
    let (legacy_credential, _) =
        make_credential_call_with_rp(&mut channel, &user_id, None, "legacy.example.org")
            .await
            .expect("Failed to register legacy credential");

    let mut request = make_credential_request(&user_id, None, "example.org");
    request.exclude = Some(vec![create_credential(&[1; 16]), legacy_credential]);

    // Without the extension the legacy credential does not count.
    channel
        .webauthn_make_credential(&request)
        .await
        .expect("Failed to register without appidExclude");

    request.extensions = Some(MakeCredentialsRequestExtensions {
        appid_exclude: Some("legacy.example.org".to_owned()),
        ..Default::default()
    });
    let result = channel.webauthn_make_credential(&request).await;
    assert!(
        matches!(
            result,
            Err(WebAuthnError::Ctap(CtapError::CredentialExcluded))
        ),
        "expected CredentialExcluded, got {result:?}"
    );

    // An unrelated AppID does not block the registration.
    request.extensions = Some(MakeCredentialsRequestExtensions {
        appid_exclude: Some("other.example.org".to_owned()),
        ..Default::default()
    });
    channel
        .webauthn_make_credential(&request)
        .await
        .expect("Failed to register with an unrelated appidExclude");
}

#[test(tokio::test)]
async fn preflight_mixed_allow_list() {
    // Get assertion with a mixed allow_list that contains 2 real ones. Should remove the two fake ones in preflight

    let mut device = get_virtual_device();
    let mut channel = device.channel(ChannelSettings::default()).await.unwrap();

    let user_id: [u8; 32] = thread_rng().gen();

    let state_recv = channel.get_ux_update_receiver();
    let (first_credential, _) = make_credential_call(&mut channel, &user_id, None)
        .await
        .expect("Failed to register first credential");
    let (second_credential, hash) = make_credential_call(&mut channel, &user_id, None)
        .await
        .expect("Failed to register second credential");

    let allow_list = vec![
        create_credential(&[9, 8, 7, 6, 5, 4, 3, 2, 1]),
        first_credential.clone(),
        create_credential(&[8, 7, 6, 5, 4, 3, 2, 1, 9]),
        second_credential.clone(),
    ];

    let filtered_list = ctap2_preflight(&mut channel, &allow_list, &hash, "example.org")
        .await
        .expect("preflight failed");
    assert_eq!(filtered_list.len(), 2);
    assert_eq!(filtered_list[0].id, first_credential.id);
    assert_eq!(filtered_list[1].id, second_credential.id);

    let res = get_assertion_call(&mut channel, allow_list)
        .await
        .expect("getAssertion call failed");
    // We have non-discoverable credentials here, so the authenticator
    // will return on the first one in the allow_list it finds
    assert_eq!(res.assertions.len(), 1);
    assert_eq!(
        res.assertions[0]
            .credential_id
            .as_ref()
            .expect("Assertion 0 has no credential ID")
            .id,
        filtered_list[0].id
    );

    expected_uv_updates(
        state_recv,
        &[UvUpdate::PresenceRequired, UvUpdate::PresenceRequired],
    )
    .await;
}
