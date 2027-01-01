find_package(Threads REQUIRED)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/FluentBitTest.cmake)

include_directories(acutest/)

define_property(GLOBAL PROPERTY CHECK_PROGRAMS
  BRIEF_DOCS "Runtime Test Programs"
  FULL_DOCS "Runtime Test Programs")
set_property(GLOBAL PROPERTY CHECK_PROGRAMS "")

# Macro to set definitions
macro(FLB_RT_TEST BUILT src)
  if (${BUILT})
    list(APPEND CHECK_PROGRAMS
      ${src}
      )
  endif()
endmacro()

# Macro to set definitions
macro(FLB_RT_CORE_TEST BUILT src)
    list(APPEND CHECK_PROGRAMS
      ${src}
      )
endmacro()

# Core
FLB_RT_CORE_TEST(FLB_COROUTINE_TIMEOUT    "core-timeout.c")
FLB_RT_CORE_TEST(FLB_INTERNAL_LOGGER      "core_internal_logger.c")
FLB_RT_CORE_TEST(FLB_DOWNSTREAM_ACCEPT_TIMEOUT "core_accept_timeout.c")
# Uses POSIX alarm()/sigaction() for a watchdog; skip on Windows.
if(NOT FLB_SYSTEM_WINDOWS)
  FLB_RT_CORE_TEST(FLB_CORE_SHUTDOWN_SPIN   "core_shutdown_spin.c")
endif()
FLB_RT_CORE_TEST(1 "http_client_chunked.c")

FLB_RT_TEST(FLB_CHUNK_TRACE "core_chunk_trace.c")

# Input Plugins
FLB_RT_TEST(FLB_IN_EVENT_TEST   "in_event_test.c")
# FLB_IN_WINEVTLOG is only enabled on Windows builds
FLB_RT_TEST(FLB_IN_WINEVTLOG    "in_winevtlog.c")
FLB_RT_TEST(FLB_IN_WINDOWS_EXPORTER_METRICS "in_windows_exporter_metrics_tcp.c")

if(FLB_OUT_LIB)
  if(${CMAKE_SYSTEM_NAME} MATCHES "Linux" OR ${CMAKE_SYSTEM_NAME} MATCHES "Darwin")
    FLB_RT_TEST(FLB_IN_NODE_EXPORTER_METRICS "in_node_exporter_metrics.c")
  endif()

  # These plugins works only on Linux
  if(${CMAKE_SYSTEM_NAME} MATCHES "Linux")
    FLB_RT_TEST(FLB_IN_CPU            "in_cpu.c")
    FLB_RT_TEST(FLB_IN_THERMAL        "in_thermal.c")
    FLB_RT_TEST(FLB_IN_DISK           "in_disk.c")
    FLB_RT_TEST(FLB_IN_MEM            "in_mem.c")
    FLB_RT_TEST(FLB_IN_PROC           "in_proc.c")
    FLB_RT_TEST(FLB_IN_NETIF          "in_netif.c")
    FLB_RT_TEST(FLB_IN_PODMAN_METRICS "in_podman_metrics.c")
    FLB_RT_TEST(FLB_IN_SERIAL         "in_serial.c")
    FLB_RT_TEST(FLB_IN_DOCKER        "in_docker.c")
  endif()
  FLB_RT_TEST(FLB_IN_HEAD          "in_head.c")
  FLB_RT_TEST(FLB_IN_LIB           "in_lib.c")
  FLB_RT_TEST(FLB_IN_DUMMY         "in_dummy.c")
  FLB_RT_TEST(FLB_IN_HTTP          "in_http.c")
  FLB_RT_TEST(FLB_IN_ELASTICSEARCH "in_elasticsearch.c")
  FLB_RT_TEST(FLB_IN_MQTT          "in_mqtt.c")
  FLB_RT_TEST(FLB_IN_OPENTELEMETRY "in_opentelemetry.c")
  FLB_RT_TEST(FLB_IN_RANDOM        "in_random.c")
  FLB_RT_TEST(FLB_IN_STATSD        "in_statsd.c")
  FLB_RT_TEST(FLB_IN_SPLUNK        "in_splunk.c")
  FLB_RT_TEST(FLB_IN_SYSLOG        "in_syslog.c")
  FLB_RT_TEST(FLB_IN_TAIL          "in_tail.c")
  FLB_RT_TEST(FLB_IN_UDP           "in_udp.c")
  FLB_RT_TEST(FLB_IN_TCP          "in_tcp.c")
  FLB_RT_TEST(FLB_IN_FORWARD       "in_forward.c")
  # The test commands rely on a POSIX shell
  if(NOT FLB_SYSTEM_WINDOWS)
    FLB_RT_TEST(FLB_IN_EXEC        "in_exec.c")
  endif()
  FLB_RT_TEST(FLB_IN_FLUENTBIT_METRICS "in_fluentbit_metrics.c")
  FLB_RT_TEST(FLB_IN_PROMETHEUS_REMOTE_WRITE "in_prometheus_remote_write.c")
  FLB_RT_TEST(FLB_IN_PROMETHEUS_TEXTFILE "in_prometheus_textfile.c")
  FLB_RT_TEST(FLB_IN_KUBERNETES_EVENTS "in_kubernetes_events.c")
  if(FLB_HAVE_LIBYAML)
    FLB_RT_TEST(FLB_IN_OPENTELEMETRY "in_opentelemetry_routing.c")
  endif()
  if (FLB_IN_SYSTEMD)
    FLB_RT_TEST(FLB_IN_SYSTEMD        "in_systemd.c")
  endif ()
endif()

if (FLB_CUSTOM_CALYPTIA)
    set(CALYPTIA_TEST_LINK_LIBS
        ${FLB_TEST_LINK_LIBRARY}
        ${CMAKE_THREAD_LIBS_INIT}
    )

    set(CALYPTIA_TESTS
        "custom_calyptia_test.c"
        "custom_calyptia_registration_retry_test.c"
        "custom_calyptia_input_test.c"
        "in_calyptia_fleet_test.c"
    )

    foreach(TEST_SOURCE ${CALYPTIA_TESTS})
        get_filename_component(TEST_NAME ${TEST_SOURCE} NAME_WE)

        set(TEST_TARGET "flb-rt-${TEST_NAME}")
        add_executable(${TEST_TARGET} ${TEST_SOURCE})

        if("${FLB_TEST_LINK_LIBRARY}" STREQUAL "fluent-bit-static")
            target_sources(${TEST_TARGET} PRIVATE
                "../../plugins/custom_calyptia/calyptia.c"
                "../../plugins/in_calyptia_fleet/in_calyptia_fleet.c"
            )
        endif()

        target_link_libraries(${TEST_TARGET}
            ${CALYPTIA_TEST_LINK_LIBS}
        )

        add_test(NAME ${TEST_TARGET}
                 COMMAND ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/${TEST_TARGET}
                 WORKING_DIRECTORY ${CMAKE_HOME_DIRECTORY}/build)

        set_tests_properties(${TEST_TARGET} PROPERTIES LABELS "runtime")
        add_dependencies(${TEST_TARGET} ${FLB_TEST_LINK_LIBRARY})
    endforeach()
endif()

if(FLB_IN_LIB AND FLB_OUT_HTTP AND FLB_OUT_NULL AND FLB_IN_STORAGE_BACKLOG)
  FLB_RT_TEST(FLB_IN_STORAGE_BACKLOG "in_storage_backlog.c")
endif()

if(FLB_IN_EBPF)
    # Define common variables
    set(EBPF_TEST_INCLUDE_DIRS
        ${CMAKE_SOURCE_DIR}/plugins/in_ebpf/traces/includes
    )

    set(EBPF_TEST_LINK_LIBS
        ${FLB_TEST_LINK_LIBRARY}
        ${CMAKE_THREAD_LIBS_INIT}
        ${SYSTEMD_LIB}
        -lbpf
    )

    # Function to create eBPF handler tests
    function(add_ebpf_handler_test name source_file handler_file)
        set(TEST_TARGET "flb-rt-in_ebpf_${name}_handler")

        # Add executable
        add_executable(${TEST_TARGET}
            ${source_file}
            ${handler_file}
        )

        # Set include directories
        target_include_directories(${TEST_TARGET} PRIVATE
            ${EBPF_TEST_INCLUDE_DIRS}
        )

        # Link libraries
        target_link_libraries(${TEST_TARGET}
            ${EBPF_TEST_LINK_LIBS}
        )

        # Add test
        add_test(NAME ${TEST_TARGET}
                COMMAND ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/${TEST_TARGET}
                WORKING_DIRECTORY ${CMAKE_HOME_DIRECTORY}/build)

        # Set test properties
        set_tests_properties(${TEST_TARGET} PROPERTIES LABELS "runtime")
    endfunction()

    # Add handler tests
    add_ebpf_handler_test(
        "bind"
        "in_ebpf_bind_handler.c"
        "../../plugins/in_ebpf/traces/bind/handler.c"
    )

    add_ebpf_handler_test(
        "signal"
        "in_ebpf_signal_handler.c"
        "../../plugins/in_ebpf/traces/signal/handler.c"
    )

    add_ebpf_handler_test(
        "malloc"
        "in_ebpf_malloc_handler.c"
        "../../plugins/in_ebpf/traces/malloc/handler.c"
    )

    add_ebpf_handler_test(
        "tcp"
        "in_ebpf_tcp_handler.c"
        "../../plugins/in_ebpf/traces/tcp/handler.c"
    )

    add_ebpf_handler_test(
        "exec"
        "in_ebpf_exec_handler.c"
        "../../plugins/in_ebpf/traces/exec/handler.c"
    )

    add_ebpf_handler_test(
        "openssl"
        "in_ebpf_openssl_handler.c"
        "../../plugins/in_ebpf/traces/openssl/handler.c"
    )

    add_ebpf_handler_test(
        "sched"
        "in_ebpf_sched_handler.c"
        "../../plugins/in_ebpf/traces/sched/handler.c"
    )

    add_dependencies(flb-rt-in_ebpf_bind_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_signal_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_malloc_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_tcp_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_exec_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_openssl_handler ${FLB_TEST_LINK_LIBRARY})
    add_dependencies(flb-rt-in_ebpf_sched_handler ${FLB_TEST_LINK_LIBRARY})

endif()

# Filter Plugins
if(FLB_IN_LIB AND FLB_OUT_LIB)
  FLB_RT_TEST(FLB_FILTER_AWS             "filter_aws.c")
  FLB_RT_TEST(FLB_FILTER_CHECKLIST       "filter_checklist.c")
  FLB_RT_TEST(FLB_FILTER_EXPECT          "filter_expect.c")
  FLB_RT_TEST(FLB_FILTER_STDOUT          "filter_stdout.c")
  FLB_RT_TEST(FLB_FILTER_GREP            "filter_grep.c")
  FLB_RT_TEST(FLB_FILTER_THROTTLE        "filter_throttle.c")
  FLB_RT_TEST(FLB_FILTER_THROTTLE_SIZE   "filter_throttle_size.c")
  FLB_RT_TEST(FLB_FILTER_NEST       "filter_nest.c")
  FLB_RT_TEST(FLB_FILTER_REWRITE_TAG  "filter_rewrite_tag.c")
  FLB_RT_TEST(FLB_FILTER_KUBERNETES "filter_kubernetes.c")
  FLB_RT_TEST(FLB_FILTER_PARSER     "filter_parser.c")
  FLB_RT_TEST(FLB_FILTER_MODIFY     "filter_modify.c")
  FLB_RT_TEST(FLB_FILTER_LUA        "filter_lua.c")
  FLB_RT_TEST(FLB_FILTER_TYPE_CONVERTER "filter_type_converter.c")
  FLB_RT_TEST(FLB_FILTER_RECORD_MODIFIER "filter_record_modifier.c")
  FLB_RT_TEST(FLB_FILTER_MULTILINE       "filter_multiline.c")
  FLB_RT_TEST(FLB_FILTER_SYSINFO         "filter_sysinfo.c")
  if (FLB_WASM AND FLB_FILTER_WASM)
    FLB_RT_TEST(FLB_FILTER_WASM            "filter_wasm.c")
  endif ()
  FLB_RT_TEST(FLB_FILTER_ECS       "filter_ecs.c")
  FLB_RT_TEST(FLB_FILTER_GEOIP2    "filter_geoip2.c")
  FLB_RT_TEST(FLB_FILTER_LOG_TO_METRICS       "filter_log_to_metrics.c")
  if(FLB_IN_LIB)
    FLB_RT_TEST(FLB_FILTER_GREP "filter_counter_semantics.c")
  endif()
endif()

if(FLB_IN_LIB AND FLB_FILTER_GREP AND FLB_OUT_NULL AND FLB_OUT_HTTP)
  FLB_RT_TEST(FLB_IN_LIB "counter_parity_e2e.c")
endif()


# Output Plugins
if(FLB_IN_LIB)
  FLB_RT_TEST(1                        "output_throttle_runtime.c")
  FLB_RT_TEST(FLB_OUT_LIB              "core_engine.c")
  FLB_RT_TEST(FLB_OUT_LIB              "core_log.c")
  FLB_RT_TEST(FLB_OUT_LIB              "core_routes.c")
  FLB_RT_TEST(FLB_OUT_LIB              "config_map_opts.c")
  FLB_RT_TEST(FLB_OUT_COUNTER          "out_counter.c")
  FLB_RT_TEST(FLB_OUT_AZURE_BLOB       "out_azure_blob_compression.c")
  FLB_RT_TEST(FLB_OUT_CALYPTIA         "out_calyptia.c")
  FLB_RT_TEST(FLB_OUT_AZURE_KUSTO      "out_azure_kusto.c")
  FLB_RT_TEST(FLB_OUT_ARVANCLOUD_CLOUDLOGS "out_arvancloud_cloudlogs.c")
  FLB_RT_TEST(FLB_OUT_DATADOG          "out_datadog.c")
  FLB_RT_TEST(FLB_OUT_SKYWALKING       "out_skywalking.c")
  FLB_RT_TEST(FLB_OUT_ES               "out_elasticsearch.c")
  FLB_RT_TEST(FLB_OUT_OPENSEARCH       "out_opensearch.c")
  FLB_RT_TEST(FLB_OUT_EXIT             "out_exit.c")
  FLB_RT_TEST(FLB_OUT_FLOWCOUNTER      "out_flowcounter.c")
  FLB_RT_TEST(FLB_OUT_FORWARD          "out_forward.c")
  # Reproduce Linux UDP disconnection using connect(AF_UNSPEC).
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    FLB_RT_TEST(FLB_OUT_GELF             "out_gelf.c")
  endif()
  FLB_RT_TEST(FLB_OUT_HTTP             "out_http.c")
  FLB_RT_TEST(FLB_OUT_KAFKA            "out_kafka.c")
  FLB_RT_TEST(FLB_OUT_LIB              "out_lib.c")
  FLB_RT_TEST(FLB_OUT_LOGDNA           "out_logdna.c")
  FLB_RT_TEST(FLB_OUT_LOKI             "out_loki.c")
  FLB_RT_TEST(FLB_OUT_NULL             "out_null.c")
  FLB_RT_TEST(FLB_OUT_ORACLE_LOG_ANALYTICS "out_oracle_log_analytics.c")
  FLB_RT_TEST(FLB_OUT_PLOT             "out_plot.c")
  FLB_RT_TEST(FLB_OUT_RETRY            "out_retry.c")
  FLB_RT_TEST(FLB_OUT_SPLUNK           "out_splunk.c")
  FLB_RT_TEST(FLB_OUT_STDOUT           "out_stdout.c")
  FLB_RT_TEST(FLB_OUT_SYSLOG           "out_syslog.c")
  FLB_RT_TEST(FLB_OUT_TCP              "out_tcp.c")
  FLB_RT_TEST(FLB_OUT_UDP              "out_udp.c")

  if (FLB_RECORD_ACCESSOR)
    FLB_RT_TEST(FLB_OUT_STACKDRIVER      "out_stackdriver.c")
  endif()

  FLB_RT_TEST(FLB_OUT_CLOUDWATCH_LOGS   "out_cloudwatch.c")
  FLB_RT_TEST(FLB_OUT_KINESIS_FIREHOSE  "out_firehose.c")
  FLB_RT_TEST(FLB_OUT_KINESIS_STREAMS   "out_kinesis.c")
  if(FLB_OUT_FORWARD AND FLB_OUT_LOKI)
    if (FLB_RECORD_ACCESSOR AND FLB_OUT_STACKDRIVER)
      FLB_RT_TEST(FLB_OUT_LIB "group_counter_semantics.c")
    endif()
  endif()
  FLB_RT_TEST(FLB_OUT_FILE              "out_file.c")
  FLB_RT_TEST(FLB_OUT_FILE              "out_file_rotation.c")
  FLB_RT_TEST(FLB_OUT_S3                "out_s3.c")
  FLB_RT_TEST(FLB_OUT_GCS               "out_gcs.c")
  if (FLB_IN_OPENTELEMETRY AND FLB_OUT_S3)
    FLB_RT_TEST(FLB_OUT_S3              "out_s3_otlp_json.c")
  endif()
  FLB_RT_TEST(FLB_OUT_TD                "out_td.c")
  FLB_RT_TEST(FLB_OUT_INFLUXDB          "out_influxdb.c")
  FLB_RT_TEST(FLB_OUT_CHRONICLE         "out_chronicle.c")

endif()

if (FLB_PROCESSOR_METRICS_SELECTOR)
  FLB_RT_TEST(FLB_PROCESSOR_METRICS_SELECTOR "processor_metrics_selector.c")
endif()

if (FLB_PROCESSOR_LABELS)
  FLB_RT_TEST(FLB_PROCESSOR_LABELS "processor_labels.c")
endif()

FLB_RT_TEST(FLB_PROCESSOR_JOURNALD_OTEL "processor_journald_otel.c")

if (FLB_PROCESSOR_CONTENT_MODIFIER)
  FLB_RT_TEST(FLB_PROCESSOR_CONTENT_MODIFIER "processor_content_modifier.c")
endif()

if (FLB_PROCESSOR_CUMULATIVE_TO_DELTA)
  FLB_RT_TEST(FLB_PROCESSOR_CUMULATIVE_TO_DELTA
              "processor_cumulative_to_delta.c")
endif()

# HTTP Client Debug (requires -DFLB_HTTP_CLIENT_DEBUG=On)
if(FLB_HTTP_CLIENT_DEBUG)
  FLB_RT_TEST(FLB_OUT_TD           "http_callbacks.c")
endif()

set(SYSTEMD_LIB, "")
if(FLB_HAVE_SYSTEMD)
    set(SYSTEMD_LIB, "systemd")
endif()

if(FLB_SYSTEM_WINDOWS)
  set(FLB_TESTS_DATA_PATH ${CMAKE_CURRENT_BINARY_DIR})
  file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/data"
       DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
  configure_file("${PROJECT_SOURCE_DIR}/conf/parsers.conf"
                 "${CMAKE_CURRENT_BINARY_DIR}/data/common/parsers.conf"
                 COPYONLY)
else()
  set(FLB_TESTS_DATA_PATH ${CMAKE_CURRENT_SOURCE_DIR})
endif()
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/flb_tests_runtime.h.in"
  "${CMAKE_CURRENT_SOURCE_DIR}/flb_tests_runtime.h"
  )

set(FLB_RT_SIMPLE_SYSTEMS_TESTS
  in_cpu.c
  in_disk.c
  in_dummy.c
  in_head.c
  in_mem.c
  in_proc.c
  in_random.c
  )

set(FLB_RT_CASE_TESTS
  filter_kubernetes.c
  filter_modify.c
  out_opensearch.c
  out_stackdriver.c
  out_syslog.c
  processor_content_modifier.c
  )

foreach(source_file ${CHECK_PROGRAMS})
  get_filename_component(o_source_file_we ${source_file} NAME_WE)
  set(source_file_we flb-rt-${o_source_file_we})
  if(FLB_WITHOUT_${source_file_we})
    message("Skipping test ${source_file_we}")
  else()
    set(resolved_source_file ${source_file})
    list(FIND FLB_RT_SIMPLE_SYSTEMS_TESTS ${source_file} simple_systems_test)
    if(NOT simple_systems_test EQUAL -1)
      set(resolved_source_file in_simple_systems.c)
    endif()

    add_executable(
      ${source_file_we}
      ${resolved_source_file}
      )
    if(o_source_file_we STREQUAL "filter_wasm")
      target_include_directories(${source_file_we} PRIVATE
        ${CMAKE_SOURCE_DIR}/${FLB_PATH_LIB_WASM_MICRO_RUNTIME}/core/iwasm/include)
    endif()
    add_sanitizers(${source_file_we})
    if(MSVC AND o_source_file_we STREQUAL "filter_aws")
      target_compile_options(${source_file_we} PRIVATE /Zc:preprocessor)
    endif()
    if(o_source_file_we STREQUAL "in_thermal" AND FLB_TEST_LINK_LIBRARY STREQUAL "fluent-bit-static")
      # The test calls the hwmon reader directly. Resolve its dependencies from the core archive.
      target_link_libraries(${source_file_we} flb-plugin-in_thermal)
    endif()
    target_link_libraries(${source_file_we}
      ${FLB_TEST_LINK_LIBRARY}
      ${CMAKE_THREAD_LIBS_INIT}
      ${SYSTEMD_LIB}
      )
    if(o_source_file_we STREQUAL "filter_wasm")
      # Direct wrapper calls require an explicit WASM runtime dependency.
      target_link_libraries(${source_file_we} flb-wasm-static)
    endif()
    if(o_source_file_we STREQUAL "in_windows_exporter_metrics_tcp")
      target_link_libraries(${source_file_we}
        flb-plugin-in_windows_exporter_metrics
        )
    endif()
      if(FLB_AVRO_ENCODER)
        target_link_libraries(${source_file_we} avro-static jansson)
      endif()
    list(FIND FLB_RT_CASE_TESTS ${source_file} case_test)
    if(NOT case_test EQUAL -1 AND NOT CMAKE_CROSSCOMPILING)
      flb_add_runtime_test_cases(${source_file_we})
    else()
      add_test(NAME ${source_file_we}
              COMMAND ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/${source_file_we}
              WORKING_DIRECTORY ${CMAKE_HOME_DIRECTORY}/build)
      set_tests_properties(${source_file_we} PROPERTIES LABELS "runtime")
    endif()
    set_property(TARGET ${source_file_we} APPEND_STRING PROPERTY COMPILE_FLAGS "-D${o_source_file_we}")
  endif()
endforeach()

if(TARGET flb-rt-in_http)
  target_compile_definitions(flb-rt-in_http PRIVATE
    JWKS_TLS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../integration/scenarios/in_splunk/certificate")
endif()

if(TARGET flb-rt-out_file AND FLB_IN_FORWARD)
  target_compile_definitions(flb-rt-out_file PRIVATE FLB_RT_OUT_FILE_IN_FORWARD)
endif()

if(TARGET flb-rt-processor_journald_otel AND FLB_PROCESSOR_OPENTELEMETRY_ENVELOPE)
  target_compile_definitions(flb-rt-processor_journald_otel PRIVATE JOURNALD_TEST_ENVELOPE)
endif()

if(TEST flb-rt-output_throttle_runtime)
  set_tests_properties(flb-rt-output_throttle_runtime PROPERTIES TIMEOUT 120)
endif()

function(flb_runtime_lock_tests resource_name)
  foreach(test_name ${ARGN})
    if (TEST ${test_name})
      set_property(TEST ${test_name} APPEND PROPERTY RESOURCE_LOCK "${resource_name}")
    endif()
  endforeach()
endfunction()

# Most runtime tests can run concurrently under `ctest -j`.
# Only serialize executables that bind the same well-known port.
flb_runtime_lock_tests("runtime-port-2020"
  flb-rt-core_internal_logger
  flb-rt-filter_wasm)

flb_runtime_lock_tests("runtime-port-4318"
  flb-rt-in_opentelemetry
  flb-rt-in_opentelemetry_routing
  flb-rt-processor_cumulative_to_delta)

flb_runtime_lock_tests("runtime-port-5170"
  flb-rt-in_tcp
  flb-rt-out_tcp)
