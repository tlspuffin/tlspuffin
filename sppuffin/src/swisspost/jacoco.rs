use std::env;

use jni::errors::Result as JniResult;
use jni::objects::{Global, JByteArray, JObject, JObjectArray, JString, JValue};
use jni::signature::RuntimeMethodSignature;
use jni_macros::jni_str;
use puffin::algebra::error::FnError;

use crate::swisspost::jni::get_jvm;

type JavaGlobal = Global<JObject<'static>>;

const DEFAULT_JMX_URL: &str = "service:jmx:rmi:///jndi/rmi://127.0.0.1:9010/jmxrmi";
const JACOCO_RUNTIME_MBEAN: &str = "org.jacoco:type=Runtime";

pub struct JacocoCoverageClient {
    connector: JavaGlobal,
    connection: JavaGlobal,
    runtime_mbean: JavaGlobal,
}

impl JacocoCoverageClient {
    pub fn from_env() -> Result<Self, FnError> {
        let url = env::var("SPP_JACOCO_JMX_URL").unwrap_or_else(|_| DEFAULT_JMX_URL.to_string());
        Self::connect(&url)
    }

    fn connect(url: &str) -> Result<Self, FnError> {
        let vm = get_jvm()?;
        let (connector, connection, runtime_mbean) = vm
            .attach_current_thread(|env| -> JniResult<(JavaGlobal, JavaGlobal, JavaGlobal)> {
                let url_class = env.find_class(jni_str!("javax/management/remote/JMXServiceURL"))?;
                let url_string = env.new_string(url)?;
                let url_object = JObject::from(url_string);
                let service_url = env.new_object(
                    url_class,
                    RuntimeMethodSignature::from_str("(Ljava/lang/String;)V")?
                        .method_signature(),
                    &[JValue::Object(&url_object)],
                )?;

                let factory_class =
                    env.find_class(jni_str!("javax/management/remote/JMXConnectorFactory"))?;
                let null_environment = JObject::null();
                let connector = env
                    .call_static_method(
                        factory_class,
                        jni_str!("connect"),
                        RuntimeMethodSignature::from_str(
                            "(Ljavax/management/remote/JMXServiceURL;Ljava/util/Map;)Ljavax/management/remote/JMXConnector;",
                        )?
                        .method_signature(),
                        &[
                            JValue::Object(&service_url),
                            JValue::Object(&null_environment),
                        ],
                    )?
                    .l()?;

                let connection = env
                    .call_method(
                        &connector,
                        jni_str!("getMBeanServerConnection"),
                        RuntimeMethodSignature::from_str(
                            "()Ljavax/management/MBeanServerConnection;",
                        )?
                        .method_signature(),
                        &[],
                    )?
                    .l()?;

                let object_name_class = env.find_class(jni_str!("javax/management/ObjectName"))?;
                let object_name_string = env.new_string(JACOCO_RUNTIME_MBEAN)?;
                let object_name_object = JObject::from(object_name_string);
                let runtime_mbean = env.new_object(
                    object_name_class,
                    RuntimeMethodSignature::from_str("(Ljava/lang/String;)V")?
                        .method_signature(),
                    &[JValue::Object(&object_name_object)],
                )?;

                Ok((
                    env.new_global_ref(connector)?,
                    env.new_global_ref(connection)?,
                    env.new_global_ref(runtime_mbean)?,
                ))
            })
            .map_err(|error| {
                FnError::Unknown(format!("failed to connect to JaCoCo JMX at {url}: {error}"))
            })?;

        Ok(Self {
            connector,
            connection,
            runtime_mbean,
        })
    }

    pub fn get_execution_data(&self, reset: bool) -> Result<Vec<u8>, FnError> {
        let vm = get_jvm()?;
        vm.attach_current_thread(|env| -> JniResult<Vec<u8>> {
            let boolean_class = env.find_class(jni_str!("java/lang/Boolean"))?;
            let reset_argument = env.new_object(
                boolean_class,
                RuntimeMethodSignature::from_str("(Z)V")?.method_signature(),
                &[JValue::Bool(reset)],
            )?;
            let arguments = JObjectArray::<JObject>::new(env, 1, &reset_argument)?;

            let boolean_type = env.new_string("boolean")?;
            let signature = JObjectArray::<JString>::new(env, 1, &boolean_type)?;

            let arguments_object = JObject::from(arguments);
            let signature_object = JObject::from(signature);
            let operation_name = env.new_string("getExecutionData")?;
            let operation_name_object = JObject::from(operation_name);
            let execution_data = env
                .call_method(
                    self.connection.as_obj(),
                    jni_str!("invoke"),
                    RuntimeMethodSignature::from_str(
                        "(Ljavax/management/ObjectName;Ljava/lang/String;[Ljava/lang/Object;[Ljava/lang/String;)Ljava/lang/Object;",
                    )?
                    .method_signature(),
                    &[
                        JValue::Object(self.runtime_mbean.as_obj()),
                        JValue::Object(&operation_name_object),
                        JValue::Object(&arguments_object),
                        JValue::Object(&signature_object),
                    ],
                )?
                .l()?;
            let byte_array = JByteArray::cast_local(env, execution_data)?;
            env.convert_byte_array(byte_array)
        })
        .map_err(|error| {
            FnError::Unknown(format!("failed to retrieve JaCoCo execution data: {error}"))
        })
    }

    pub fn close(&self) {
        if let Ok(vm) = get_jvm() {
            if let Err(error) = vm.attach_current_thread(|env| -> JniResult<()> {
                env.call_method(
                    self.connector.as_obj(),
                    jni_str!("close"),
                    RuntimeMethodSignature::from_str("()V")?.method_signature(),
                    &[],
                )?;
                Ok(())
            }) {
                log::warn!("Failed to close JaCoCo JMX connection: {error}");
            }
        }
    }
}

/// Visit each probe marked as covered in a JaCoCo execution-data stream.
pub fn visit_covered_probes(data: &[u8], mut visit: impl FnMut(u64, usize)) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }

    let mut reader = ExecDataReader::new(data);
    if reader.read_u8()? != 0x01 || reader.read_u16()? != 0xc0c0 {
        return Err("invalid JaCoCo execution-data header".to_string());
    }
    let _version = reader.read_u16()?;

    while reader.has_remaining() {
        match reader.read_u8()? {
            0x01 => {
                if reader.read_u16()? != 0xc0c0 {
                    return Err("invalid JaCoCo execution-data header".to_string());
                }
                let _version = reader.read_u16()?;
            }
            0x10 => {
                let _session_id = reader.read_utf()?;
                let _start_time = reader.read_u64()?;
                let _dump_time = reader.read_u64()?;
            }
            0x11 => {
                let class_id = reader.read_u64()?;
                let _class_name = reader.read_utf()?;
                let probe_count = reader.read_var_int()? as usize;
                let mut packed = 0;

                for probe_index in 0..probe_count {
                    if probe_index % 8 == 0 {
                        packed = reader.read_u8()?;
                    }
                    if packed & 1 != 0 {
                        visit(class_id, probe_index);
                    }
                    packed >>= 1;
                }
            }
            block => {
                return Err(format!("unknown JaCoCo execution-data block: {block:#04x}"));
            }
        }
    }

    Ok(())
}

struct ExecDataReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> ExecDataReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn has_remaining(&self) -> bool {
        self.position < self.data.len()
    }

    fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| "truncated JaCoCo execution data".to_string())?;
        let bytes = &self.data[self.position..end];
        self.position = end;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_var_int(&mut self) -> Result<u32, String> {
        let mut value = 0_u32;
        let mut shift = 0;

        loop {
            let byte = self.read_u8()?;
            let bits = u32::from(byte & 0x7f);
            if shift == 28 && bits > 0x0f {
                return Err("JaCoCo probe count overflows an integer".to_string());
            }
            value |= bits << shift;

            if byte & 0x80 == 0 {
                return Ok(value);
            }
            if shift == 28 {
                return Err("invalid JaCoCo variable-length integer".to_string());
            }
            shift += 7;
        }
    }

    fn read_utf(&mut self) -> Result<String, String> {
        let length = usize::from(self.read_u16()?);
        let bytes = self.read_bytes(length)?;
        let mut units = Vec::with_capacity(length);
        let mut index = 0;

        while index < bytes.len() {
            let first = bytes[index];
            match first >> 4 {
                0..=7 => {
                    units.push(u16::from(first));
                    index += 1;
                }
                12..=13 => {
                    let second = *bytes
                        .get(index + 1)
                        .ok_or_else(|| "truncated JaCoCo UTF string".to_string())?;
                    if second & 0xc0 != 0x80 {
                        return Err("invalid JaCoCo UTF continuation byte".to_string());
                    }
                    units.push((u16::from(first & 0x1f) << 6) | u16::from(second & 0x3f));
                    index += 2;
                }
                14 => {
                    let second = *bytes
                        .get(index + 1)
                        .ok_or_else(|| "truncated JaCoCo UTF string".to_string())?;
                    let third = *bytes
                        .get(index + 2)
                        .ok_or_else(|| "truncated JaCoCo UTF string".to_string())?;
                    if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                        return Err("invalid JaCoCo UTF continuation byte".to_string());
                    }
                    units.push(
                        (u16::from(first & 0x0f) << 12)
                            | (u16::from(second & 0x3f) << 6)
                            | u16::from(third & 0x3f),
                    );
                    index += 3;
                }
                _ => return Err("invalid JaCoCo modified UTF string".to_string()),
            }
        }

        String::from_utf16(&units).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::visit_covered_probes;

    #[test]
    fn reads_covered_probe_indexes_from_execution_data() {
        let class_id = 0x0123_4567_89ab_cdef_u64;
        let mut data = vec![0x01, 0xc0, 0xc0, 0x10, 0x07];
        data.extend_from_slice(&[0x10, 0x00, 0x01, b's']);
        data.extend_from_slice(&[0; 16]);
        data.push(0x11);
        data.extend_from_slice(&class_id.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x03, b'a', b'/', b'C']);
        data.extend_from_slice(&[0x09, 0b1000_0101, 0b0000_0001]);

        let mut covered = Vec::new();
        visit_covered_probes(&data, |id, probe| covered.push((id, probe))).unwrap();

        assert_eq!(
            covered,
            vec![(class_id, 0), (class_id, 2), (class_id, 7), (class_id, 8)]
        );
    }
}
