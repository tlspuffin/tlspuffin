use std::env;
use std::path::Path;
use std::sync::Mutex;

use jni::{JNIVersion, JavaVM};
use once_cell::sync::Lazy;
use puffin::algebra::error::FnError;

const DEFAULT_CLASSPATH_ENTRIES: &[&str] = &[
    "/home/binj/Documents/stageM2/e-voting/voting-server/target/classes",
    "/home/binj/Documents/stageM2/e-voting/control-component/target/classes",
    "/home/binj/Documents/stageM2/e-voting/domain/target/classes",
    "/home/binj/Documents/stageM2/crypto-primitives/target/classes",
    "/home/binj/Documents/stageM2/e-voting-libraries/e-voting-libraries-domain/target/classes",
    "/home/binj/Documents/stageM2/e-voting-libraries/e-voting-libraries-protocol-algorithms/target/classes",
    "/home/binj/Documents/stageM2/e-voting-libraries/e-voting-libraries-direct-trust/target/classes",
    "/home/binj/.m2/repository/ch/post/it/evoting/cryptoprimitives/crypto-primitives/1.5.2.1/crypto-primitives-1.5.2.1.jar",
    "/home/binj/.m2/repository/ch/post/it/evoting/domain/domain/1.5.3.2/domain-1.5.3.2.jar",
    "/home/binj/.m2/repository/ch/post/it/evoting/evotinglibraries/e-voting-libraries-domain/1.5.2.1/e-voting-libraries-domain-1.5.2.1.jar",
    "/home/binj/.m2/repository/ch/post/it/evoting/evotinglibraries/e-voting-libraries-architecture/1.5.2.1/e-voting-libraries-architecture-1.5.2.1.jar",
    "/home/binj/.m2/repository/ch/post/it/evoting/evotinglibraries/e-voting-libraries-protocol-algorithms/1.5.2.1/e-voting-libraries-protocol-algorithms-1.5.2.1.jar",
    "/home/binj/.m2/repository/ch/post/it/evoting/evotinglibraries/e-voting-libraries-direct-trust/1.5.2.1/e-voting-libraries-direct-trust-1.5.2.1.jar",
    "/home/binj/.m2/repository/com/google/guava/guava/33.5.0-jre/guava-33.5.0-jre.jar",
    "/home/binj/.m2/repository/com/google/guava/failureaccess/1.0.3/failureaccess-1.0.3.jar",
    "/home/binj/.m2/repository/com/google/guava/listenablefuture/9999.0-empty-to-avoid-conflict-with-guava/listenablefuture-9999.0-empty-to-avoid-conflict-with-guava.jar",
    "/home/binj/.m2/repository/org/jspecify/jspecify/1.0.0/jspecify-1.0.0.jar",
    "/home/binj/.m2/repository/com/google/errorprone/error_prone_annotations/2.41.0/error_prone_annotations-2.41.0.jar",
    "/home/binj/.m2/repository/com/google/j2objc/j2objc-annotations/3.1/j2objc-annotations-3.1.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/core/jackson-databind/2.20.0/jackson-databind-2.20.0.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/core/jackson-core/2.20.0/jackson-core-2.20.0.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/core/jackson-annotations/2.20/jackson-annotations-2.20.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/datatype/jackson-datatype-jdk8/2.20.0/jackson-datatype-jdk8-2.20.0.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/datatype/jackson-datatype-jsr310/2.20.0/jackson-datatype-jsr310-2.20.0.jar",
    "/home/binj/.m2/repository/com/fasterxml/jackson/dataformat/jackson-dataformat-yaml/2.20.0/jackson-dataformat-yaml-2.20.0.jar",
    "/home/binj/.m2/repository/com/networknt/json-schema-validator/1.5.9/json-schema-validator-1.5.9.jar",
    "/home/binj/.m2/repository/com/ethlo/time/itu/1.14.0/itu-1.14.0.jar",
    "/home/binj/.m2/repository/org/yaml/snakeyaml/2.4/snakeyaml-2.4.jar",
    "/home/binj/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.82/bcprov-jdk18on-1.82.jar",
    "/home/binj/.m2/repository/org/bouncycastle/bcpkix-jdk18on/1.82/bcpkix-jdk18on-1.82.jar",
    "/home/binj/.m2/repository/org/bouncycastle/bcutil-jdk18on/1.82/bcutil-jdk18on-1.82.jar",
    "/home/binj/.m2/repository/org/apache/activemq/artemis-jakarta-client/2.44.0/artemis-jakarta-client-2.44.0.jar",
    "/home/binj/.m2/repository/org/apache/activemq/artemis-core-client/2.44.0/artemis-core-client-2.44.0.jar",
    "/home/binj/.m2/repository/org/apache/activemq/artemis-commons/2.44.0/artemis-commons-2.44.0.jar",
    "/home/binj/.m2/repository/org/apache/activemq/artemis-selector/2.44.0/artemis-selector-2.44.0.jar",
    "/home/binj/.m2/repository/commons-beanutils/commons-beanutils/1.11.0/commons-beanutils-1.11.0.jar",
    "/home/binj/.m2/repository/commons-collections/commons-collections/3.2.2/commons-collections-3.2.2.jar",
    "/home/binj/.m2/repository/commons-logging/commons-logging/1.3.6/commons-logging-1.3.6.jar",
    "/home/binj/.m2/repository/jakarta/jms/jakarta.jms-api/3.1.0/jakarta.jms-api-3.1.0.jar",
    "/home/binj/.m2/repository/io/netty/netty-common/4.1.128.Final/netty-common-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-buffer/4.1.128.Final/netty-buffer-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-codec-http/4.1.128.Final/netty-codec-http-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-codec-socks/4.1.128.Final/netty-codec-socks-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-transport/4.1.128.Final/netty-transport-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-resolver/4.1.128.Final/netty-resolver-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-codec/4.1.128.Final/netty-codec-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-handler/4.1.128.Final/netty-handler-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-handler-proxy/4.1.128.Final/netty-handler-proxy-4.1.128.Final.jar",
    "/home/binj/.m2/repository/io/netty/netty-transport-native-unix-common/4.1.128.Final/netty-transport-native-unix-common-4.1.128.Final.jar",
    "/home/binj/.m2/repository/org/jgroups/jgroups/5.3.13.Final/jgroups-5.3.13.Final.jar",
    "/home/binj/.m2/repository/org/slf4j/slf4j-api/2.0.17/slf4j-api-2.0.17.jar",
];

fn java_classpath() -> String {
    env::var("SPP_JAVA_CLASSPATH").unwrap_or_else(|_| DEFAULT_CLASSPATH_ENTRIES.join(":"))
}

// Concrete Global handle type for Java objects
static JVM: Lazy<Mutex<Result<JavaVM, String>>> = Lazy::new(|| {
    let classpath = java_classpath();
    for entry in classpath.split(':').filter(|entry| !entry.is_empty()) {
        if !Path::new(entry).exists() {
            log::warn!("Java classpath entry does not exist: {}", entry);
        }
    }

    let jvm_args = jni::InitArgsBuilder::new()
        .version(JNIVersion::V1_8)
        .option(format!("-Djava.class.path={classpath}"))
        .option("-Xcheck:jni")
        .build();
    Mutex::new(
        jvm_args
            .map_err(|e| format!("failed to build JVM init args: {e}"))
            .and_then(|args| JavaVM::new(args).map_err(|e| format!("failed to create JVM: {e}"))),
    )
});

/// The get_jvm() function gives the jni::JavaVM. The JVM is lazylly initialized on the first call,
/// so the first call can be subtsantially longer.
/// It is thread safe.
/// For now the jvm parameters are hardcoded TODO: change that
///
/// #Examples
/// ```
/// use sppuffin::swisspost::jni::get_jvm;
/// let jvm = get_jvm().unwrap();
/// jvm.attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<()> {
/// // Call a method with signature: String concat(String str)
///     let hello = env.new_string("Hello")?;
///     let arg = env.new_string("world")?;
///     let result = env.call_method(
///         hello,
///         jni_macros::jni_str!("concat"),
///         jni_macros::jni_sig!((str: JString) -> JString),
///         &[jni::JValue::Object(&arg)],
///     )?;
///     Ok(())
/// });
/// ```
pub fn get_jvm() -> Result<JavaVM, FnError> {
    let guard = JVM.lock().unwrap();
    guard.as_ref().cloned().map_err(|e| {
        FnError::Malformed(format!(
            "JVM not initialized: {e}. Set SPP_JAVA_CLASSPATH to override the Java classpath."
        ))
    })
}
