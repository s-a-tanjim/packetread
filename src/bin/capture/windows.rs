use windows_sys::{
    core::GUID,
    Win32::{
        NetworkManagement::{
            IpHelper::{ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToAlias},
            Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH},
        },
        System::Com::IIDFromString,
    },
};

/// Resolve an Npcap device path to its Windows connection name, including user renames.
pub(super) fn adapter_alias(device: &str) -> Option<String> {
    let guid_text = device.strip_prefix(r"\Device\NPF_")?;
    if guid_text.len() != 38 || !guid_text.starts_with('{') || !guid_text.ends_with('}') {
        return None;
    }
    let wide: Vec<u16> = guid_text.encode_utf16().chain([0]).collect();
    let mut guid = GUID::default();
    let mut luid = NET_LUID_LH::default();
    let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: wide is NUL-terminated. All output pointers refer to writable storage,
    // and the alias buffer length is passed in UTF-16 code units.
    unsafe {
        if IIDFromString(wide.as_ptr(), &mut guid) != 0
            || ConvertInterfaceGuidToLuid(&guid, &mut luid) != 0
            || ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) != 0
        {
            return None;
        }
    }
    let end = alias.iter().position(|&c| c == 0)?;
    (end > 0).then(|| String::from_utf16_lossy(&alias[..end]))
}
