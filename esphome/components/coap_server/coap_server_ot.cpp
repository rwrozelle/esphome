#include "coap_server_ot.h"
#ifdef USE_COAP_SERVER_OPENTHREAD
#include "esphome/core/application.h"
#include "esphome/core/log.h"
#include "esphome/components/openthread/openthread.h"
#include "cbor.h"
#include <initializer_list>
#include <openthread/ip6.h>

#ifndef SuccessOrExit
#define SuccessOrExit(aStatus) \
  do { \
    if ((aStatus) != 0) { \
      goto exit; \
    } \
  } while (false)
#endif
#ifdef USE_LOGGER
#include "esphome/components/logger/logger.h"
#endif

namespace esphome::coap_server {

ESPHOME_LOG_TAG(TAG, "coap_server");
// Scheduler ids: the log flush, then one client ping interval per client slot
static constexpr uint32_t LOG_FLUSH_ID = 0;
static constexpr uint32_t PING_ID_BASE = 1;

// Determine the response type from the type of request CON or NON
static otCoapType response_type(otMessage *request) {
  return otCoapMessageGetType(request) == OT_COAP_TYPE_CONFIRMABLE ? OT_COAP_TYPE_ACKNOWLEDGMENT
                                                                   : OT_COAP_TYPE_NON_CONFIRMABLE;
}

void CoapServerOT::setup() {
  CoapServer::setup();
  if (this->is_failed())
    return;

  this->resources_.init(CoapServer::count_resources());

  // Lock openthread and start CoAP
  openthread::InstanceLock lock = openthread::InstanceLock::acquire();
  otInstance *instance = lock.get_instance();
  otError err = otCoapStart(instance, USE_COAP_SERVER_PORT);
  if (err != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "otCoapStart: %s", otThreadErrorToString(err));
    this->mark_failed(LOG_STR("CoAP start failed"));
    return;
  }
  ESP_LOGI(TAG, "CoAP server started on port %u", USE_COAP_SERVER_PORT);
  // For use in callbacks (in openthread task)
  this->instance_ = instance;

#if defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK)
  // The OpenThread library is built without block-wise transfer, so the handler sends each block
  ClearAllBytes(this->wk_resource_);
  this->wk_resource_.mUriPath = ".well-known/core";
  this->wk_resource_.mHandler = &CoapServerOT::handle_well_known_core;
  this->wk_resource_.mContext = this;
  otCoapAddResource(this->instance_, &this->wk_resource_);
  ESP_LOGD(TAG, "Add CoAP Server Resource: /.well-known/core");
#else
  // Register .well-known/core as a block-wise resource so OT handles blocks 1+ automatically.
  // mTransmitHook is called by ProcessBlock2Request for block_number > 0, using mLastResponse
  // (cached by ProcessBlockwiseSend after block 0) to reconstruct response options.
  ClearAllBytes(this->wk_bw_resource_);
  this->wk_bw_resource_.mUriPath = ".well-known/core";
  this->wk_bw_resource_.mHandler = &CoapServerOT::handle_well_known_core;
  this->wk_bw_resource_.mTransmitHook = &CoapServerOT::wk_blockwise_transmit_hook;
  this->wk_bw_resource_.mReceiveHook = nullptr;
  this->wk_bw_resource_.mContext = this;
  otCoapAddBlockWiseResource(this->instance_, &this->wk_bw_resource_);
  ESP_LOGD(TAG, "Add CoAP BlockWise Resource: /.well-known/core");
#endif

  // Configure the /info resource
  this->resources_.push_back(ehCoapResource());
  ehCoapResource *info_resource = &(this->resources_[this->resources_.size() - 1]);
  info_resource->server = this;
  info_resource->observable = false;
  strncpy(info_resource->path, "info", sizeof(info_resource->path));
  strncpy(info_resource->domain, "device", sizeof(info_resource->domain));
  info_resource->type = EntityType::ENTITYTYPE_DEVICE;
  info_resource->mUriPath = info_resource->path;
  info_resource->mHandler = &CoapServerOT::handle_info_request;
  info_resource->mContext = info_resource;
  info_resource->oscore_exempt = true;
  otCoapAddResource(instance, info_resource);
  ESP_LOGD(TAG, "Add CoAP Server Resource: /%s", info_resource->mUriPath);

  // Configure the /ping resource (not in resources_ so it is excluded from .well-known/core)
  this->ping_resource_.server = this;
  this->ping_resource_.observable = false;
  strncpy(this->ping_resource_.path, "ping", sizeof(this->ping_resource_.path));
  this->ping_resource_.mUriPath = this->ping_resource_.path;
  this->ping_resource_.mHandler = &CoapServerOT::handle_ping_request;
  this->ping_resource_.mContext = &this->ping_resource_;
  otCoapAddResource(instance, &this->ping_resource_);
  ESP_LOGD(TAG, "Add CoAP Server Resource: /%s", this->ping_resource_.mUriPath);

  // Add Component Resources in alphabetical order by rt (domain) so that
  // senml indices are assigned alphabetically.
  uint16_t senml_index = 1;
#ifdef USE_BINARY_SENSOR
  for (binary_sensor::BinarySensor *entity : App.get_binary_sensors()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_BINARY_SENSOR, entity, true, senml_index);
  }
#endif  // USE_BINARY_SENSOR
#ifdef USE_BUTTON
  for (button::Button *entity : App.get_buttons()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_BUTTON, entity, false, senml_index);
  }
#endif  // USE_BUTTON
#ifdef USE_LOCK
  for (lock::Lock *entity : App.get_locks()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_LOCK, entity, true, senml_index);
  }
#endif  // USE_LOCK
#ifdef USE_NUMBER
  for (number::Number *entity : App.get_numbers()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_NUMBER, entity, true, senml_index);
  }
#endif  // USE_NUMBER
#ifdef USE_SENSOR
  for (sensor::Sensor *entity : App.get_sensors()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_SENSOR, entity, true, senml_index);
  }
#endif  // USE_SENSOR
#ifdef USE_SWITCH
  for (switch_::Switch *entity : App.get_switches()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_SWITCH, entity, true, senml_index);
  }
#endif  // USE_SWITCH
#ifdef USE_TEXT_SENSOR
  for (text_sensor::TextSensor *entity : App.get_text_sensors()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_TEXT_SENSOR, entity, true, senml_index);
  }
#endif  // USE_TEXT_SENSOR
#ifdef USE_VALVE
  for (valve::Valve *entity : App.get_valves()) {
    if (entity->is_internal())
      continue;
    this->add_coap_resource_(EntityType::ENTITYTYPE_VALVE, entity, true, senml_index);
  }
#endif  // USE_VALVE
#ifdef USE_LOGGER
  this->add_coap_resource_(EntityType::ENTITYTYPE_LOG, nullptr, true, senml_index);
  this->logs_resource_ = &(this->resources_[this->resources_.size() - 1]);
  this->log_buf_[0] = 0x9F;  // CBOR indefinite-length array start
  this->log_buf_pos_ = 1;
  if (logger::global_logger != nullptr)
    logger::global_logger->add_log_callback(this, CoapServer::log_callback);
  this->schedule_log_flush_();
#endif  // USE_LOGGER

}  // setup()

bool CoapServerOT::teardown() {
  // CoAP is stopped first: an unanswered CON notification holds an observer as its context
  {
    openthread::InstanceLock lock = openthread::InstanceLock::acquire();
    otInstance *instance = lock.get_instance();
#if defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK)
    otCoapRemoveResource(instance, &this->wk_resource_);
#else
    otCoapRemoveBlockWiseResource(instance, &this->wk_bw_resource_);
#endif
    for (auto &res : this->resources_)
      otCoapRemoveResource(instance, &res);
    otCoapRemoveResource(instance, &this->ping_resource_);
    otCoapStop(instance);
  }
  LockGuard lock(this->lock_);
  for (ehCoapObserver **list : {&this->active_observers_, &this->free_observers_, &this->release_observers_}) {
    for (ehCoapObserver *cur = *list; cur != nullptr;) {
      ehCoapObserver *next = cur->next;
      delete cur;
      cur = next;
    }
    *list = nullptr;
  }
  this->observer_nodes_ = 0;
  return true;
}  // teardown()

void CoapServerOT::dump_config() {
  ESP_LOGCONFIG(TAG, "CoAP Server:\n  Listen Port: %d\n  Resources: %" PRIu32 "\n  Link-format: %u bytes",
                USE_COAP_SERVER_PORT, (uint32_t) (this->resources_.size() - 1), (unsigned) this->link_format_size_);
  if (!this->subscription_confirm_) {
    ESP_LOGCONFIG(TAG,
                  "  Server Ping: interval=%" PRIu32 "s timeout=%" PRIu32 "s\n"
                  "  Client Ping: interval=%" PRIu32 "s timeout=%" PRIu32 "s",
                  this->server_ping_interval_ms_ / 1000,
                  (uint32_t) std::max((this->server_ping_interval_ms_ / 1000.0f * this->server_ping_timeout_ratio_),
                                      (float) 1.0f),
                  this->client_ping_interval_ms_ / 1000,
                  (uint32_t) std::max((this->client_ping_interval_ms_ / 1000.0f * this->client_ping_timeout_ratio_),
                                      (float) 1.0f));
  } else {
    ESP_LOGCONFIG(TAG, "  Observe Retry: %" PRIu8, this->observe_retry_);
  }
#ifdef USE_COAP_OSCORE
  ESP_LOGCONFIG(TAG, "  OSCORE: enabled");
#endif
}  // dump_config()

// static handler — context is CoapServerOT* (set via wk_bw_resource_.mContext = this)
void CoapServerOT::handle_well_known_core(void *context, otMessage *message, const otMessageInfo *message_info) {
  if (otCoapMessageGetCode(message) != OT_COAP_CODE_GET)
    return;

  CoapServerOT *self = static_cast<CoapServerOT *>(context);
  otInstance *instance = self->instance_;

#if !(defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK))
  // Refresh wk_source_ each call (idempotent; link_format_buf_ is read-only after setup()).
  // OT holds &wk_source_ as ctx for blocks 1+, so it must outlive the handler — member storage satisfies this.
  self->wk_source_.data = self->link_format_buf_.get();
  self->wk_source_.data_len = self->link_format_size_;
  self->wk_source_.content_format = OT_COAP_OPTION_CONTENT_FORMAT_LINK_FORMAT;
  self->wk_source_.read_fn = nullptr;
#endif

  otError error = OT_ERROR_NONE;
  otMessage *response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr)
    return;

  // Read Block2 hint from request: Block2(NUM=0, M=false, SZX) means "I can handle SZX-sized blocks".
  otCoapOptionIterator iterator;
  uint64_t block2_value = 0;
  bool has_block2 = (otCoapOptionIteratorInit(&iterator, message) == OT_ERROR_NONE &&
                     otCoapOptionIteratorGetFirstOptionMatching(&iterator, OT_COAP_OPTION_BLOCK2) != nullptr &&
                     otCoapOptionIteratorGetOptionUintValue(&iterator, &block2_value) == OT_ERROR_NONE);

#if defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK)
  if (has_block2) {
    self->send_well_known_block_(message, message_info, response, block2_value);
    return;
  }
#endif

  SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
  SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_LINK_FORMAT));

#if !(defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK))
  if (has_block2) {
    // Echo Block2 back with NUM=0: ProcessBlockwiseSend reads this to drive the first block,
    // then caches the response (mLastResponse) so ProcessBlock2Request can serve blocks 1+.
    // OT never updates M from the transmit hook, so it must be right here.
    auto szx = static_cast<otCoapBlockSzx>(block2_value & 0x7);
    const bool more = self->link_format_size_ > (16u << szx);
    SuccessOrExit(error = otCoapMessageAppendBlock2Option(response, 0, more, szx));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otCoapSendResponseBlockWise(instance, response, message_info, &self->wk_source_,
                                                      &CoapServerOT::source_transmit_hook));
  } else
#endif
  {
    // No Block2 hint — send inline (payload must fit in one UDP packet).
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otMessageAppend(response, self->link_format_buf_.get(),
                                          static_cast<uint16_t>(self->link_format_size_)));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
  }

exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr)
      otMessageFree(response);
  }
}  // handle_well_known_core

#if defined(USE_ZEPHYR) && !defined(CONFIG_OPENTHREAD_COAP_BLOCK)
// One block per request, as the network transport sends it
void CoapServerOT::send_well_known_block_(otMessage *message, const otMessageInfo *message_info, otMessage *response,
                                          uint64_t block2_value) {
  // Block2 value: NUM << 4 | M << 3 | SZX; SZX is capped at 6 (1024 bytes)
  const uint8_t szx = std::min<uint8_t>(block2_value & 0x7, 6);
  const uint64_t num = block2_value >> 4;
  const size_t block_size = 16u << szx;
  const size_t total = this->link_format_size_;
  const bool in_range = num < (total + block_size - 1) / block_size;
  const size_t offset = in_range ? num * block_size : 0;
  const size_t len = in_range ? std::min(block_size, total - offset) : 0;
  otError error = OT_ERROR_NONE;

  if (in_range) {
    SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
    SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_LINK_FORMAT));
    SuccessOrExit(error = otCoapMessageAppendBlock2Option(response, static_cast<uint32_t>(num), offset + len < total,
                                                          static_cast<otCoapBlockSzx>(szx)));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otMessageAppend(response, this->link_format_buf_.get() + offset, static_cast<uint16_t>(len)));
  } else {
    SuccessOrExit(error =
                      otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_BAD_REQUEST));
  }
  SuccessOrExit(error = otCoapSendResponse(this->instance_, response, message_info));

exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    otMessageFree(response);
  }
}
#else
// static — transmit-hook wrapper for blocks 1+: ProcessBlock2Request calls mTransmitHook(mContext, ...)
// where mContext = CoapServerOT*.  Delegates to CoapServer::blockwise_transmit_hook with &wk_source_.
otError CoapServerOT::wk_blockwise_transmit_hook(void *ctx, uint8_t *block, uint32_t pos, uint16_t *len, bool *more) {
  CoapServerOT *self = static_cast<CoapServerOT *>(ctx);
  return source_transmit_hook(&self->wk_source_, block, pos, len, more);
}

// static
otError CoapServerOT::source_transmit_hook(void *ctx, uint8_t *block, uint32_t pos, uint16_t *len, bool *more) {
  return CoapServer::blockwise_transmit_hook(ctx, block, pos, len, more) ? OT_ERROR_NONE : OT_ERROR_INVALID_ARGS;
}
#endif

// static handler
void CoapServerOT::handle_notification_ack(void *context, otMessage *message, const otMessageInfo *message_info,
                                           otError error) {
  if (error == OT_ERROR_NONE) {
    ESP_LOGV(TAG, "Received coap notification ACK");
  } else {
    ESP_LOGI(TAG, "Notification ACK failed: %s, cancelling observer", otThreadErrorToString(error));
  }
  // The node stays off the free list while con_pending is set, so context still points at the observer it was sent for
  ehCoapObserver *observer = static_cast<ehCoapObserver *>(context);
  auto *server = static_cast<CoapServerOT *>(global_coap_server);
  LockGuard lock(server->lock_);
  if (error != OT_ERROR_NONE && observer->resource != nullptr)
    server->free_observer_(observer);
  server->finish_con_(observer);
}

void CoapServerOT::handle_entity_request(ehCoapResource *resource, otMessage *message,
                                         const otMessageInfo *message_info, const EntityType type) {
  otError error = OT_ERROR_NONE;
  otMessage *response = nullptr;
  otInstance *instance = this->instance_;
  uint8_t payload_buffer[COAP_PAYLOAD_MAX_SIZE];
  size_t payload_len = 0;
  uint16_t msg_offset{0};
  uint16_t msg_len{0};

  this->touch_client_(*message_info);

#ifdef USE_COAP_OSCORE
  uint8_t oscore_plain[256];
  size_t oscore_plain_len = 0;
  OscoreRequestInfo oscore_req_info{};
  if (!this->oscore_unprotect_request_(message, resource, oscore_plain, sizeof(oscore_plain), &oscore_plain_len,
                                       &oscore_req_info)) {
    this->send_oscore_refusal_(nullptr, message, message_info, oscore_req_info);
    return;
  }
  // For protected requests, override msg_offset/msg_len to use plaintext.
  // inner layout: [code(1)] [options] [0xFF] [payload]
  // We only need to extract the payload here; code/options are handled below.
  const bool oscore_protected = (oscore_plain_len > 0);
  if (oscore_protected) {
    size_t inner_pos = 0;
    if (!oscore_inner_payload_offset(oscore_plain, oscore_plain_len, &inner_pos)) {
      response = otCoapNewMessage(instance, nullptr);
      if (response) {
        otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_BAD_REQUEST);
        otCoapSendResponse(instance, response, message_info);
      }
      return;
    }
    msg_offset = (uint16_t) inner_pos;
    msg_len = (uint16_t) (oscore_plain_len - inner_pos);
  }
#endif  // USE_COAP_OSCORE

  // When OSCORE is active, the outer code is POST (for plain GET) or FETCH (for GET+Observe).
  // The actual method is in oscore_plain[0]. Use the inner code for dispatch.
#ifdef USE_COAP_OSCORE
  const otCoapCode effective_code =
      oscore_protected ? static_cast<otCoapCode>(oscore_plain[0]) : otCoapMessageGetCode(message);
  ESP_LOGV(TAG, "OSCORE handler: path=%s protected=%d plain_len=%u effective_code=0x%02x", resource->mUriPath,
           (int) oscore_protected, (unsigned) oscore_plain_len, (int) effective_code);
#else
  const otCoapCode effective_code = otCoapMessageGetCode(message);
#endif

  response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr)
    return;

  if (type == ENTITYTYPE_UNKNOWN) {
    SuccessOrExit(
        error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_METHOD_NOT_ALLOWED));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
  } else if (effective_code == OT_COAP_CODE_GET) {
    uint8_t observe = 3;
    bool observe_option_present = false;
    ehCoapObserver *observer = nullptr;
    if (resource->observable) {
      observe = this->observe_(message);
      observe_option_present = (observe < 3);
      observer = this->get_observer_(message, message_info);
      ehCoapObserver *obs = nullptr;
      if (observe_option_present && observer != nullptr && observe == 0) {
        observe_option_present = false;
      }
      if (observe_option_present) {
        if (observe == 0) {
          bool is_con = (otCoapMessageGetType(message) == OT_COAP_TYPE_CONFIRMABLE);
          if (this->get_subscription_confirm() != is_con) {
            ESP_LOGW(TAG, "OSCORE: CON/NON mismatch for %s: server_confirm=%d client_is_con=%d", resource->mUriPath,
                     (int) this->get_subscription_confirm(), (int) is_con);
            SuccessOrExit(
                error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_BAD_REQUEST));
            SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
            goto exit;
          }
          {
            LockGuard lock(this->lock_);
            for (ehCoapObserver *stale = this->active_observers_; stale != nullptr; stale = stale->next) {
              if (stale->resource == resource &&
                  otIp6IsAddressEqual(&stale->message_info.mPeerAddr, &message_info->mPeerAddr)) {
                ESP_LOGD(TAG, "Replace stale observer from restarted client: /%s", resource->path);
                this->free_observer_(stale);
                break;
              }
            }
          }
          ESP_LOGD(TAG, "Create Observer: /%s", resource->path);
          otCoapToken token;
          SuccessOrExit(error = otCoapMessageReadToken(message, &token));
          obs = this->new_observer_(resource, *message_info, token, otCoapMessageGetType(message));
#ifdef USE_COAP_OSCORE
          if (obs != nullptr && oscore_protected) {
            memcpy(obs->oscore_req_piv, oscore_req_info.piv, oscore_req_info.piv_len);
            obs->oscore_req_piv_len = oscore_req_info.piv_len;
            memcpy(obs->oscore_req_kid, oscore_req_info.kid, oscore_req_info.kid_len);
            obs->oscore_req_kid_len = oscore_req_info.kid_len;
          }
#endif
          if (obs != nullptr) {
            bool client_known;
            {
              LockGuard guard(this->lock_);
              client_known = (this->find_client_(message_info->mPeerAddr) != nullptr);
            }
            if (!client_known)
              this->new_client_(*message_info);
          }
        } else if (observe == 1 && observer != nullptr) {
          ESP_LOGD(TAG, "Cancel Observer: /%s", resource->path);
          LockGuard lock(this->lock_);
          this->free_observer_(observer);
        }
        if (obs != nullptr)
          observer = obs;
      }
    }
    ehCoapResource *cbor_res = (observer != nullptr) ? observer->resource : resource;
    payload_len = this->cbor_output_(payload_buffer, COAP_PAYLOAD_MAX_SIZE, cbor_res->entity, cbor_res->type);
    if (payload_len == 0) {
      ESP_LOGW(TAG, "cbor_output_ returned 0 for path=%s type=%d", resource->mUriPath, (int) resource->type);
      SuccessOrExit(
          error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_INTERNAL_ERROR));
      SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
      goto exit;
    }
#ifdef USE_COAP_OSCORE
    if (oscore_protected) {
      uint8_t inner[COAP_PAYLOAD_MAX_SIZE + 8];
      size_t inner_len = oscore_build_inner_cbor(0x45, payload_buffer, payload_len, inner, sizeof(inner));
      uint8_t ciphertext[COAP_PAYLOAD_MAX_SIZE + OSCORE_TAG_LEN + 8];
      size_t cipher_len =
          this->oscore_protect_response_(inner, inner_len, oscore_req_info, false, ciphertext, sizeof(ciphertext));
      if (cipher_len == 0) {
        SuccessOrExit(
            error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_INTERNAL_ERROR));
        SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
        goto exit;
      }
      // Outer: 2.04 Changed, or 2.05 Content when it carries Observe (RFC 8613 §4.1.3.5), + empty OSCORE option
      const bool with_observe = resource->observable && observer != nullptr && observe_option_present && observe == 0;
      SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message),
                                                      with_observe ? OT_COAP_CODE_CONTENT : OT_COAP_CODE_CHANGED));
      if (with_observe)
        SuccessOrExit(error = otCoapMessageAppendObserveOption(response, observer->observe_serial++));
      SuccessOrExit(error = otCoapMessageAppendOption(response, 9, 0, nullptr));  // OSCORE option, empty
      SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
      SuccessOrExit(error = otMessageAppend(response, ciphertext, (uint16_t) cipher_len));
      SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
      goto exit;
    }
#endif  // USE_COAP_OSCORE
    SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
    if (resource->observable && observer != nullptr && observe_option_present && observe == 0) {
      SuccessOrExit(error = otCoapMessageAppendObserveOption(response, observer->observe_serial++));
    }
    SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otMessageAppend(response, payload_buffer, (uint16_t) payload_len));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
  } else if ((type == ENTITYTYPE_SWITCH || type == ENTITYTYPE_BUTTON || type == ENTITYTYPE_NUMBER ||
              type == ENTITYTYPE_LOCK || type == ENTITYTYPE_VALVE) &&
             effective_code == OT_COAP_CODE_POST) {
#ifdef USE_COAP_OSCORE
    if (!oscore_protected) {
      msg_offset = otMessageGetOffset(message);
      msg_len = otMessageGetLength(message) - msg_offset;
    }
    // else msg_offset/msg_len already set from plaintext above
#else
    msg_offset = otMessageGetOffset(message);
    msg_len = otMessageGetLength(message) - msg_offset;
#endif
    // The command runs on the main loop, which sends the reply with the new state (B8)
    uint8_t msg_buf[COMMAND_PAYLOAD_MAX];
    const uint8_t *post_payload = msg_buf;
    if (msg_len > sizeof(msg_buf)) {
      SuccessOrExit(
          error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_REQUEST_TOO_LARGE));
      SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
      goto exit;
    }
#ifdef USE_COAP_OSCORE
    if (oscore_protected) {
      post_payload = oscore_plain + msg_offset;
    } else {
      otMessageRead(message, msg_offset, msg_buf, msg_len);
    }
#else
    otMessageRead(message, msg_offset, msg_buf, msg_len);
#endif
    {
      PendingCommand cmd{};
      make_command_(resource, message, message_info, post_payload, msg_len, &cmd);
#ifdef USE_COAP_OSCORE
      cmd.oscore_protected = oscore_protected;
      cmd.oscore_req_info = oscore_req_info;
#endif
      this->queue_command_(cmd, message, message_info, response);
      response = nullptr;  // sent or freed by queue_command_
    }
  } else {
    ESP_LOGW(TAG, "Method Not Allowed for path=%s effective_code=0x%02x", resource->mUriPath, (int) effective_code);
    SuccessOrExit(
        error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_METHOD_NOT_ALLOWED));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
  }
exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr)
      otMessageFree(response);
  }
}  // handle_entity_request()

bool CoapServerOT::make_command_(ehCoapResource *resource, otMessage *message, const otMessageInfo *message_info,
                                 const uint8_t *payload, size_t payload_len, PendingCommand *cmd) {
  if (payload_len > sizeof(cmd->payload))
    return false;
  cmd->resource = resource;
  cmd->message_info = *message_info;
  cmd->confirmable = otCoapMessageGetType(message) == OT_COAP_TYPE_CONFIRMABLE;
  otCoapMessageReadToken(message, &cmd->token);
  if (payload_len > 0)
    memcpy(cmd->payload, payload, payload_len);
  cmd->payload_len = static_cast<uint8_t>(payload_len);
  return true;
}

void CoapServerOT::queue_command_(const PendingCommand &cmd, otMessage *message, const otMessageInfo *message_info,
                                  otMessage *response) {
  int slot = -1;
  {
    LockGuard lock(this->lock_);
    for (size_t i = 0; i < this->pending_commands_.size(); i++) {
      if (this->pending_commands_[i].resource == nullptr) {
        this->pending_commands_[i] = cmd;
        slot = static_cast<int>(i);
        break;
      }
    }
  }
  otError error = OT_ERROR_NONE;
  if (slot < 0) {
    SuccessOrExit(
        error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_SERVICE_UNAVAILABLE));
    SuccessOrExit(error = otCoapSendResponse(this->instance_, response, message_info));
    return;
  }
  this->defer([this, slot]() { this->run_command_(static_cast<uint8_t>(slot)); });
  if (!cmd.confirmable) {
    otMessageFree(response);  // a NON request gets only the reply
    return;
  }
  // Empty ACK now, so the client stops retransmitting; OpenThread copies the token, which aiocoap ignores here
  SuccessOrExit(error = otCoapMessageInitResponse(response, message, OT_COAP_TYPE_ACKNOWLEDGMENT, OT_COAP_CODE_EMPTY));
  SuccessOrExit(error = otCoapSendResponse(this->instance_, response, message_info));
  return;
exit:
  otMessageFree(response);
}

void CoapServerOT::run_command_(uint8_t slot) {
  PendingCommand cmd;
  {
    LockGuard lock(this->lock_);
    cmd = this->pending_commands_[slot];
  }
  if (cmd.resource == nullptr)
    return;
  uint8_t payload[COAP_PAYLOAD_MAX_SIZE];
  size_t payload_len = 0;
#ifdef USE_BUTTON
  if (cmd.resource->type == ENTITYTYPE_BUTTON) {
    static_cast<button::Button *>(cmd.resource->entity)->press();
  } else
#endif
  {
    apply_entity_post(cmd.resource->entity, cmd.resource->type, cmd.resource->action, cmd.payload, cmd.payload_len);
    payload_len = this->cbor_output_(payload, sizeof(payload), cmd.resource->entity, cmd.resource->type);
  }
  this->send_command_reply_(cmd, payload, payload_len);
  LockGuard lock(this->lock_);
  this->pending_commands_[slot].resource = nullptr;
}

void CoapServerOT::send_command_reply_(const PendingCommand &cmd, const uint8_t *payload, size_t payload_len) {
  const bool is_button = cmd.resource->type == ENTITYTYPE_BUTTON;
  // 2.04 with the new state; a button has no state. 5.00 when the state could not be encoded.
  const bool ok = is_button || payload_len > 0;
  openthread::InstanceLock lock = openthread::InstanceLock::acquire();
  otInstance *instance = lock.get_instance();
  otError error = OT_ERROR_NONE;
  otMessage *message = otCoapNewMessage(instance, nullptr);
  if (message == nullptr) {
    ESP_LOGW(TAG, "No message buffer for the reply to /%s", cmd.resource->mUriPath);
    return;
  }
  SuccessOrExit(error = coap_message_init(message,
                                          cmd.confirmable ? OT_COAP_TYPE_CONFIRMABLE : OT_COAP_TYPE_NON_CONFIRMABLE,
                                          ok ? OT_COAP_CODE_CHANGED : OT_COAP_CODE_INTERNAL_ERROR));
  SuccessOrExit(error = otCoapMessageWriteToken(message, &cmd.token));
#ifdef USE_COAP_OSCORE
  if (ok && cmd.oscore_protected) {
    uint8_t inner[COAP_PAYLOAD_MAX_SIZE + 8];
    size_t inner_len = 1;
    inner[0] = OT_COAP_CODE_CHANGED;
    if (!is_button)
      inner_len = oscore_build_inner_cbor(OT_COAP_CODE_CHANGED, payload, payload_len, inner, sizeof(inner));
    uint8_t ciphertext[COAP_PAYLOAD_MAX_SIZE + OSCORE_TAG_LEN + 8];
    size_t cipher_len =
        this->oscore_protect_response_(inner, inner_len, cmd.oscore_req_info, false, ciphertext, sizeof(ciphertext));
    if (cipher_len == 0) {
      error = OT_ERROR_FAILED;
      goto exit;
    }
    SuccessOrExit(error = otCoapMessageAppendOption(message, 9, 0, nullptr));  // OSCORE option, empty
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(message));
    SuccessOrExit(error = otMessageAppend(message, ciphertext, static_cast<uint16_t>(cipher_len)));
  } else
#endif
      if (ok && !is_button) {
    SuccessOrExit(error = otCoapMessageAppendContentFormatOption(message, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(message));
    SuccessOrExit(error = otMessageAppend(message, payload, static_cast<uint16_t>(payload_len)));
  }
  // A CON reply is retransmitted by OpenThread until the client acknowledges it
  SuccessOrExit(error = otCoapSendRequest(instance, message, &cmd.message_info, nullptr, nullptr));
  return;
exit:
  ESP_LOGW(TAG, "Reply to /%s not sent: %s", cmd.resource->mUriPath, otThreadErrorToString(error));
  otMessageFree(message);
}

// static handler for all entity types except button
void CoapServerOT::handle_entity_request(void *context, otMessage *message, const otMessageInfo *message_info) {
  ehCoapResource *resource = static_cast<ehCoapResource *>(context);
  resource->server->handle_entity_request(resource, message, message_info, resource->type);
}

#ifdef USE_BUTTON
// static handler
void CoapServerOT::handle_button_request(void *context, otMessage *message, const otMessageInfo *message_info) {
  ehCoapResource *resource = static_cast<ehCoapResource *>(context);
  ESP_LOGV(TAG, "handle_button_request");
  resource->server->handle_button_request(resource, message, message_info);
}

void CoapServerOT::handle_button_request(ehCoapResource *resource, otMessage *message,
                                         const otMessageInfo *message_info) {
  otError error = OT_ERROR_NONE;
  otMessage *response = nullptr;
  otInstance *instance = this->instance_;

  this->touch_client_(*message_info);

  response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr) {
    return;
  }

  if (otCoapMessageGetCode(message) == OT_COAP_CODE_POST) {
#ifdef USE_COAP_OSCORE
    uint8_t oscore_plain[64];
    size_t oscore_plain_len = 0;
    OscoreRequestInfo oscore_req_info{};
    if (!this->oscore_unprotect_request_(message, resource, oscore_plain, sizeof(oscore_plain), &oscore_plain_len,
                                         &oscore_req_info)) {
      this->send_oscore_refusal_(response, message, message_info, oscore_req_info);
      return;
    }
    // A protected request's outer code is always POST; its method is the inner code
    const bool post = oscore_plain_len == 0 || oscore_plain[0] == OT_COAP_CODE_POST;
#else
    const bool post = true;
#endif
    if (post) {
      // Pressed on the main loop, which then sends the reply (B8)
      PendingCommand cmd{};
      make_command_(resource, message, message_info, nullptr, 0, &cmd);
#ifdef USE_COAP_OSCORE
      cmd.oscore_protected = oscore_plain_len > 0;
      cmd.oscore_req_info = oscore_req_info;
#endif
      this->queue_command_(cmd, message, message_info, response);
      return;
    }
#ifdef USE_COAP_OSCORE
    // Protected, with an inner code other than POST: 4.05 inside
    uint8_t inner[1] = {OT_COAP_CODE_METHOD_NOT_ALLOWED};
    uint8_t ciphertext[OSCORE_TAG_LEN + 4];
    size_t cipher_len =
        this->oscore_protect_response_(inner, 1, oscore_req_info, false, ciphertext, sizeof(ciphertext));
    if (cipher_len == 0) {
      error = OT_ERROR_FAILED;
      goto exit;
    }
    SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CHANGED));
    SuccessOrExit(error = otCoapMessageAppendOption(response, 9, 0, nullptr));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otMessageAppend(response, ciphertext, (uint16_t) cipher_len));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
#endif
  } else {
    SuccessOrExit(
        error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_METHOD_NOT_ALLOWED));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
  }
exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr) {
      otMessageFree(response);
    }
  }
}  // handle_button_request()
#endif  // USE_BUTTON

// static handler
void CoapServerOT::handle_info_request(void *context, otMessage *message, const otMessageInfo *message_info) {
  otError error = OT_ERROR_NONE;
  otMessage *response = nullptr;
  ehCoapResource *resource = static_cast<ehCoapResource *>(context);
  CoapServerOT *self = resource->server;
  otInstance *instance = self->instance_;

  if (otCoapMessageGetCode(message) != OT_COAP_CODE_GET)
    return;

  uint8_t payload_buf[512];
  size_t payload_len = encode_device_info(payload_buf, sizeof(payload_buf), self);

  response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr)
    return;

  if (payload_len == 0) {
    SuccessOrExit(
        error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_INTERNAL_ERROR));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
    goto exit;
  }
  SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
  SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
  SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
  SuccessOrExit(error = otMessageAppend(response, payload_buf, (uint16_t) payload_len));
  SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr)
      otMessageFree(response);
  }
}  // handle_info_request

// static handler
void CoapServerOT::handle_ping_request(void *context, otMessage *message, const otMessageInfo *message_info) {
  ehCoapResource *resource = static_cast<ehCoapResource *>(context);
  CoapServerOT *self = resource->server;
  otInstance *instance = self->instance_;

  if (otCoapMessageGetCode(message) != OT_COAP_CODE_GET)
    return;

  // An incoming ping is evidence the client is still alive; reset its liveness timestamp.
  // Send -1 on the first ping from a client after device boot so HA detects the reboot.
  bool boot_signal = false;
  {
    LockGuard guard(self->lock_);
    ehCoapClient *client = self->find_client_(message_info->mPeerAddr);
    if (client != nullptr) {
      client->last_response_ms = millis();
      client->ping_miss_count = 0;
      if (!client->boot_notified) {
        client->boot_notified = true;
        boot_signal = true;
      }
    } else {
      boot_signal = true;  // peer unknown = first contact after reboot
    }
  }
  otError error = OT_ERROR_NONE;
  otMessage *response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr)
    return;

  uint8_t payload_buf[16];
  size_t payload_len = self->build_ping_payload(payload_buf, boot_signal);

  SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
  SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
  SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
  SuccessOrExit(error = otMessageAppend(response, payload_buf, (uint16_t) payload_len));
  SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr)
      otMessageFree(response);
  }
}  // handle_ping_request

void CoapServerOT::shrink_observers() {
  uint8_t active_count;
  {
    LockGuard lock(this->lock_);
    ehCoapObserver *cur = this->free_observers_;
    while (cur != nullptr) {
      ehCoapObserver *next = cur->next;
      delete cur;
      this->observer_nodes_--;
      cur = next;
    }
    this->free_observers_ = nullptr;
    this->high_water_mark_ = this->active_count_;
    active_count = this->active_count_;
  }
  // Logged outside lock_: on the main loop the log callback runs at once and takes lock_
  ESP_LOGD(TAG, "Observer pool shrunk, high water mark reset to %" PRIu8, active_count);
}

void CoapServerOT::republish_all() {
  uint32_t delay_ms = 0;
  for (auto &res : this->resources_) {
    if (res.observable && res.entity != nullptr) {
      EntityBase *entity = res.entity;
      this->set_timeout(delay_ms, [this, entity]() { this->on_entity_update(entity); });
      delay_ms += 50;
    }
  }
}

// Protected Methods
void CoapServerOT::handle_observer_(ehCoapObserver *observer, ehCoapResource *expected_resource, const uint8_t *payload,
                                    size_t payload_len) {
  otError error = OT_ERROR_NONE;
  otMessage *message = nullptr;

  // Snapshot observer state and validate before acquiring the expensive InstanceLock.
  // Once lock_ is released the node may be freed and reused, so nothing below reads it except through this copy.
  // A CON send sets con_pending first, which keeps the node off the free list until OpenThread is done with it.
  bool is_con;
  uint32_t serial;
  otCoapToken token;
  otMessageInfo msg_info_copy;
#ifdef USE_COAP_OSCORE
  OscoreRequestInfo aad_info{};
#endif
  {
    LockGuard guard(this->lock_);
    if (observer->resource != expected_resource)
      return;
    bool obs_confirmable = (observer->obs_type == OT_COAP_TYPE_CONFIRMABLE);
    is_con = obs_confirmable && (observer->notify_count == 0 || observer->notify_count == 5);
    if (is_con && observer->con_pending)
      return;
    if (obs_confirmable)
      observer->notify_count = (observer->notify_count == 5) ? 1 : (observer->notify_count + 1);
    if (is_con)
      observer->con_pending = true;
    serial = observer->observe_serial++;
    token = observer->coap_token;
    msg_info_copy = observer->message_info;
#ifdef USE_COAP_OSCORE
    // AAD uses the original registration request's KID/PIV per RFC 8613 §8.3
    memcpy(aad_info.piv, observer->oscore_req_piv, observer->oscore_req_piv_len);
    aad_info.piv_len = observer->oscore_req_piv_len;
    memcpy(aad_info.kid, observer->oscore_req_kid, observer->oscore_req_kid_len);
    aad_info.kid_len = observer->oscore_req_kid_len;
#endif
  }
  openthread::InstanceLock lock = openthread::InstanceLock::acquire();
  otInstance *instance = lock.get_instance();

  message = otCoapNewMessage(instance, nullptr);
  if (message == nullptr) {
    error = OT_ERROR_NO_BUFS;
    goto exit;
  }
  SuccessOrExit(error = coap_message_init(message, is_con ? OT_COAP_TYPE_CONFIRMABLE : OT_COAP_TYPE_NON_CONFIRMABLE,
                                          OT_COAP_CODE_CONTENT));
  SuccessOrExit(error = otCoapMessageWriteToken(message, &token));
  SuccessOrExit(error = otCoapMessageAppendObserveOption(message, serial));
#ifdef USE_COAP_OSCORE
  {
    uint8_t inner[COAP_PAYLOAD_MAX_SIZE + 8];
    uint8_t ciphertext[COAP_PAYLOAD_MAX_SIZE + OSCORE_TAG_LEN + 8];
#ifdef USE_LOGGER
    // A full log batch must fit, or every one would be dropped (4 bytes of inner header)
    static_assert(LOG_BUF_SIZE + 4 <= sizeof(inner), "log batch does not fit inner");
    static_assert(LOG_BUF_SIZE + 4 + OSCORE_TAG_LEN <= sizeof(ciphertext), "log batch does not fit ciphertext");
#endif
    size_t inner_len = oscore_build_inner_cbor(0x45, payload, payload_len, inner, sizeof(inner));
    size_t cipher_len =
        this->oscore_protect_response_(inner, inner_len, aad_info, true, ciphertext, sizeof(ciphertext));
    if (cipher_len == 0) {
      error = OT_ERROR_FAILED;
      goto exit;
    }
    uint8_t oscore_opt[16];
    uint8_t opt_pos = this->oscore_build_notify_option_(oscore_opt);
    SuccessOrExit(error = otCoapMessageAppendOption(message, 9, opt_pos, oscore_opt));
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(message));
    SuccessOrExit(error = otMessageAppend(message, ciphertext, (uint16_t) cipher_len));
    SuccessOrExit(error = otCoapSendRequest(instance, message, &msg_info_copy,
                                            is_con ? CoapServerOT::handle_notification_ack : nullptr, observer));
  }
#else
  SuccessOrExit(error = otCoapMessageAppendContentFormatOption(message, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
  SuccessOrExit(error = otCoapMessageSetPayloadMarker(message));
  SuccessOrExit(error = otMessageAppend(message, payload, (uint16_t) payload_len));
  SuccessOrExit(error = otCoapSendRequest(instance, message, &msg_info_copy,
                                          is_con ? CoapServerOT::handle_notification_ack : nullptr, observer));
#endif  // USE_COAP_OSCORE
exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap send message error %d: %s", error, otThreadErrorToString(error));
    if (is_con) {
      // Not sent, so OpenThread will not call handle_notification_ack for it
      LockGuard guard(this->lock_);
      this->finish_con_(observer);
    }
    if (message != nullptr) {
      otMessageFree(message);
    }
  }
}  // handle_observer

void CoapServerOT::finish_con_(ehCoapObserver *observer) {
  observer->con_pending = false;
  if (observer->resource != nullptr)
    return;  // still subscribed
  // Freed while the CON was outstanding: move it from the release list to the free list
  ehCoapObserver **pp = &this->release_observers_;
  while (*pp != nullptr && *pp != observer)
    pp = &(*pp)->next;
  if (*pp == observer)
    *pp = observer->next;
  observer->next = this->free_observers_;
  this->free_observers_ = observer;
}

// used by add_coap_resource_
void CoapServerOT::add_coap_resource_(EntityType type, EntityBase *entity, bool observable, uint16_t &senml_index) {
  this->resources_.push_back(ehCoapResource());
  ehCoapResource *resource = &(this->resources_[this->resources_.size() - 1]);

  strncpy(resource->domain, entity_type_domain_name(type), sizeof(resource->domain) - 1);
  resource->path[0] = 'f';
  resource->path[1] = 'p';
  resource->path[2] = '/';
  {
    uint8_t pos = 3;
    append_uint16_decimal(resource->path, pos, senml_index++);
    if (type == ENTITYTYPE_SENSOR || type == ENTITYTYPE_BINARY_SENSOR || type == ENTITYTYPE_TEXT_SENSOR ||
        type == ENTITYTYPE_SWITCH || type == ENTITYTYPE_BUTTON || type == ENTITYTYPE_NUMBER ||
        type == ENTITYTYPE_LOCK || type == ENTITYTYPE_VALVE || type == ENTITYTYPE_LOG) {
      resource->path[pos++] = '/';
      resource->path[pos++] = 'g';
      resource->path[pos++] = '/';
      resource->path[pos++] = '1';
    }
    resource->path[pos] = '\0';
  }
  resource->server = this;
  resource->observable = observable;
  if (observable)
    this->add_observable_resource_();
  resource->entity = entity;
  resource->type = type;
  resource->mUriPath = resource->path;

  resource->mHandler = &CoapServerOT::handle_entity_request;
#ifdef USE_BUTTON
  if (type == ENTITYTYPE_BUTTON)
    resource->mHandler = &CoapServerOT::handle_button_request;
#endif
#ifdef USE_LOGGER
  if (type == ENTITYTYPE_LOG)
    resource->mHandler = &CoapServerOT::handle_logs_request;
#endif
  resource->mContext = resource;
  otCoapAddResource(this->instance_, resource);
  ESP_LOGD(TAG, "Add CoAP Server Resource: /%s", resource->mUriPath);

#ifdef USE_SWITCH
  if (type == ENTITYTYPE_SWITCH) {
    this->resources_.push_back(ehCoapResource());
    ehCoapResource *toggle_resource = &(this->resources_[this->resources_.size() - 1]);
    strcpy(toggle_resource->path, resource->path);                   // "fp/N/g/1"
    toggle_resource->path[strlen(toggle_resource->path) - 1] = '2';  // "fp/N/g/2"
    toggle_resource->server = this;
    toggle_resource->observable = false;
    toggle_resource->entity = entity;
    toggle_resource->type = type;
    toggle_resource->action = ACTIONTYPE_TOGGLE;
    toggle_resource->mUriPath = toggle_resource->path;
    toggle_resource->mHandler = &CoapServerOT::handle_entity_request;
    toggle_resource->mContext = toggle_resource;
    strncpy(toggle_resource->domain, resource->domain, sizeof(toggle_resource->domain));
    otCoapAddResource(this->instance_, toggle_resource);
    ESP_LOGD(TAG, "Add CoAP Server Resource: /%s", toggle_resource->mUriPath);
  }
#endif
#ifdef USE_VALVE
  if (type == ENTITYTYPE_VALVE) {
    this->resources_.push_back(ehCoapResource());
    ehCoapResource *stop_resource = &(this->resources_[this->resources_.size() - 1]);
    strcpy(stop_resource->path, resource->path);                 // "fp/N/g/1"
    stop_resource->path[strlen(stop_resource->path) - 1] = '2';  // "fp/N/g/2"
    stop_resource->server = this;
    stop_resource->observable = false;
    stop_resource->entity = entity;
    stop_resource->type = type;
    stop_resource->action = ACTIONTYPE_STOP;
    stop_resource->mUriPath = stop_resource->path;
    stop_resource->mHandler = &CoapServerOT::handle_entity_request;
    stop_resource->mContext = stop_resource;
    strncpy(stop_resource->domain, resource->domain, sizeof(stop_resource->domain));
    otCoapAddResource(this->instance_, stop_resource);
    ESP_LOGD(TAG, "Add CoAP Server Resource: /%s", stop_resource->mUriPath);
  }
#endif
}

uint8_t CoapServerOT::observe_(otMessage *message) {
  otCoapOptionIterator iter;
  otCoapOptionIteratorInit(&iter, message);
  const otCoapOption *opt = otCoapOptionIteratorGetFirstOptionMatching(&iter, OT_COAP_OPTION_OBSERVE);
  if (opt != nullptr) {
    uint64_t observe_value;
    if (otCoapOptionIteratorGetOptionUintValue(&iter, &observe_value) == OT_ERROR_NONE) {
      if (observe_value == 0)
        return 0;
      if (observe_value == 1)
        return 1;
    }
  }
  return 3;  // doesn't exist
}

ehCoapObserver *CoapServerOT::get_observer_(otMessage *message, const otMessageInfo *message_info) {
  otCoapToken coap_token;
  LockGuard lock(this->lock_);
  if (otCoapMessageReadToken(message, &coap_token) != OT_ERROR_NONE) {
    return nullptr;
  }
  for (ehCoapObserver *obs = this->active_observers_; obs != nullptr; obs = obs->next) {
    if (otCoapMessageAreTokensEqual(&obs->coap_token, &coap_token) &&
        otIp6IsAddressEqual(&obs->message_info.mPeerAddr, &message_info->mPeerAddr)) {
      return obs;
    }
  }
  return nullptr;
}

ehCoapObserver *CoapServerOT::new_observer_(ehCoapResource *resource, const otMessageInfo &message_info,
                                            const otCoapToken &token, otCoapType obs_type) {
  ehCoapObserver *obs = nullptr;
  {
    LockGuard lock(this->lock_);
    if (this->free_observers_ != nullptr) {
      obs = this->free_observers_;
      this->free_observers_ = obs->next;
      *obs = ehCoapObserver{};
    } else if (this->observer_nodes_ < this->observer_cap_) {
      obs = new ehCoapObserver();
      this->observer_nodes_++;
    }
    if (obs != nullptr) {
      obs->resource = resource;
      obs->message_info = message_info;
      obs->coap_token = token;
      obs->obs_type = obs_type;
      obs->notify_count = 0;
      // Prepend to active list only after full initialisation so on_entity_update never
      // sees a node with a valid next but a null resource.
      obs->next = this->active_observers_;
      this->active_observers_ = obs;
      this->active_count_++;
      if (this->active_count_ > this->high_water_mark_) {
        this->high_water_mark_ = this->active_count_;
      }
      if (obs_type == OT_COAP_TYPE_NON_CONFIRMABLE) {
        ehCoapClient *client = this->find_client_(message_info.mPeerAddr);
        if (client != nullptr)
          client->has_non_observer = true;
      }
    }
  }
  // Logged outside lock_, which the log callback takes
  if (obs == nullptr) {
    ESP_LOGW(TAG, "Observer limit (%u) reached", this->observer_cap_);
  }
  return obs;
}

ehCoapClient *CoapServerOT::new_client_(const otMessageInfo &message_info) {
  ehCoapClient *result = nullptr;
  {
    LockGuard lock(this->lock_);
    for (uint8_t i = 0; i < USE_COAP_SERVER_MAX_CLIENTS; i++) {
      ehCoapClient &client = this->active_clients_[i];
      if (!client.active) {
        client.peer_addr = message_info.mPeerAddr;
        client.peer_port = message_info.mPeerPort;
        client.active = true;
        client.last_ping_sent_ms = 0;
        client.last_response_ms = millis();
        client.ping_miss_count = 0;
        client.has_non_observer = false;
        client.boot_notified = false;
        client.announced = false;
        client.slot = i;
        this->active_client_count_++;
        // Observer is created before the client in handle_state_request, so
        // new_observer_ couldn't find this client to set has_non_observer.
        // Scan active_observers_ here to catch any NON observers already registered.
        for (ehCoapObserver *obs = this->active_observers_; obs != nullptr; obs = obs->next) {
          if (obs->obs_type == OT_COAP_TYPE_NON_CONFIRMABLE &&
              otIp6IsAddressEqual(&obs->message_info.mPeerAddr, &message_info.mPeerAddr)) {
            client.has_non_observer = true;
            break;
          }
        }
        result = &client;
        break;
      }
    }
  }
  // Called from a request handler on the OpenThread task: automations and the scheduler belong on the main loop
  if (result != nullptr)
    this->defer([this, result]() { this->announce_client_(result); });
  return result;
}

void CoapServerOT::announce_client_(ehCoapClient *client) {
  otIp6Address peer_addr;
  {
    LockGuard lock(this->lock_);
    if (!client->active || client->announced)
      return;  // freed again, or the slot's new client was announced already
    client->announced = true;
    peer_addr = client->peer_addr;
  }
  char addr_str[OT_IP6_ADDRESS_STRING_SIZE];
  otIp6AddressToString(&peer_addr, addr_str, sizeof(addr_str));
  this->client_connected_callback_(std::string(addr_str));
  this->ping_client_(client);
}

void CoapServerOT::ping_client_(ehCoapClient *client) {
  this->set_interval(PING_ID_BASE + client->slot, this->client_ping_interval_ms_, [this, client]() {
    if (!client->active)
      return;
    uint32_t now = millis();
    bool timed_out = false;
    bool client_recently_active = false;
    uint8_t ping_miss_count = 0;
    {
      LockGuard guard(this->lock_);
      if (client->last_ping_sent_ms != 0) {
        uint32_t timeout_ms =
            (uint32_t) std::max((this->client_ping_interval_ms_ * this->client_ping_timeout_ratio_), (float) 1000.0f);
        timed_out = (now - client->last_response_ms > timeout_ms);
        if (timed_out)
          ping_miss_count = ++client->ping_miss_count;
      }
      client_recently_active = (now - client->last_response_ms < this->client_ping_interval_ms_);
    }
    if (timed_out) {
      if (ping_miss_count >= this->client_ping_retry_) {
        ESP_LOGI(TAG, "Client ping timeout, freeing client slot %u", client->slot);
        this->free_client_(client);
        return;
      }
    }
    if (!client->has_non_observer || client_recently_active)
      return;
    openthread::InstanceLock lock = openthread::InstanceLock::acquire();
    otInstance *instance = lock.get_instance();
    otMessage *message = otCoapNewMessage(instance, nullptr);
    if (message != nullptr) {
      otCoapMessageInit(message, OT_COAP_TYPE_NON_CONFIRMABLE, OT_COAP_CODE_GET);
      otCoapMessageAppendUriPathOptions(message, "ping");
      otMessageInfo msg_info;
      ClearAllBytes(msg_info);
      msg_info.mPeerAddr = client->peer_addr;
      msg_info.mPeerPort = client->peer_port;
      {
        LockGuard guard(this->lock_);
        client->last_ping_sent_ms = now;
      }
      otError err = otCoapSendRequest(
          instance, message, &msg_info,
          [](void *ctx, otMessage *msg, const otMessageInfo *info, otError error) {
            if (error == OT_ERROR_NONE) {
              ehCoapClient *c = static_cast<ehCoapClient *>(ctx);
              LockGuard guard(static_cast<CoapServerOT *>(global_coap_server)->lock_);
              if (c->active) {
                c->last_response_ms = millis();
                c->ping_miss_count = 0;
              }
            }
          },
          client);
      if (err != OT_ERROR_NONE)
        otMessageFree(message);
    }
  });
}

void CoapServerOT::cancel_ping_client_(ehCoapClient *client) { this->cancel_interval(PING_ID_BASE + client->slot); }

ehCoapClient *CoapServerOT::find_client_(const otIp6Address &addr) {
  for (auto &client : this->active_clients_) {
    if (client.active && otIp6IsAddressEqual(&client.peer_addr, &addr))
      return &client;
  }
  return nullptr;
}

void CoapServerOT::touch_client_(const otMessageInfo &message_info) {
  LockGuard guard(this->lock_);
  ehCoapClient *client = this->find_client_(message_info.mPeerAddr);
  if (client != nullptr) {
    client->last_response_ms = millis();
    client->ping_miss_count = 0;
  }
}

void CoapServerOT::free_client_(ehCoapClient *client) {
  this->cancel_ping_client_(client);
  otIp6Address peer_addr;
  bool announced;
  {
    LockGuard lock(this->lock_);
    peer_addr = client->peer_addr;
    announced = client->announced;
    client->active = false;
    client->announced = false;
    this->active_client_count_--;
  }
  if (announced) {  // a client never reported as connected is not reported as disconnected either
    char addr_str[OT_IP6_ADDRESS_STRING_SIZE];
    otIp6AddressToString(&peer_addr, addr_str, sizeof(addr_str));
    this->client_disconnected_callback_(std::string(addr_str));
  }

  // Free all NON observers for this client in one pass under one lock acquisition.
  // CON observers are left alive — they self-cancel via handle_notification_ack on the
  // next confirmable timeout, and freeing them here would race with an in-flight message.
  // The has_non_observer update inside free_observer_ is skipped because find_client_
  // never returns an inactive slot, so we inline the unlink directly.
  {
    LockGuard lock(this->lock_);
    ehCoapObserver **pp = &this->active_observers_;
    while (*pp != nullptr) {
      ehCoapObserver *obs = *pp;
      if (obs->obs_type == OT_COAP_TYPE_NON_CONFIRMABLE &&
          otIp6IsAddressEqual(&obs->message_info.mPeerAddr, &peer_addr)) {
        *pp = obs->next;
        this->active_count_--;
        obs->resource = nullptr;
        obs->next = this->free_observers_;
        this->free_observers_ = obs;
      } else {
        pp = &obs->next;
      }
    }
  }
}

void CoapServerOT::free_observer_(ehCoapObserver *observer) {
  ehCoapObserver **pp = &this->active_observers_;
  while (*pp != nullptr && *pp != observer)
    pp = &(*pp)->next;
  if (*pp == observer) {
    *pp = observer->next;
    this->active_count_--;
  }
  if (observer->obs_type == OT_COAP_TYPE_NON_CONFIRMABLE) {
    bool has_non = false;
    for (ehCoapObserver *o = this->active_observers_; o != nullptr; o = o->next) {
      if (o->obs_type == OT_COAP_TYPE_NON_CONFIRMABLE &&
          otIp6IsAddressEqual(&o->message_info.mPeerAddr, &observer->message_info.mPeerAddr)) {
        has_non = true;
        break;
      }
    }
    if (!has_non) {
      ehCoapClient *client = this->find_client_(observer->message_info.mPeerAddr);
      if (client != nullptr)
        client->has_non_observer = false;
    }
  }
  observer->resource = nullptr;
  if (observer->con_pending) {
    // OpenThread still holds it as the context of an unanswered CON; finish_con_() frees it later
    observer->next = this->release_observers_;
    this->release_observers_ = observer;
    return;
  }
  observer->next = this->free_observers_;
  this->free_observers_ = observer;
}

void CoapServerOT::notify_observers_(ehCoapResource *resource, const uint8_t *payload, size_t payload_len) {
  // Collect matching observers under lock_ then notify outside it.
  // Holding lock_ while calling handle_observer_ (which acquires InstanceLock) would
  // invert the lock order against OT callbacks that hold InstanceLock and acquire lock_.
  // Storing resource alongside the pointer lets handle_observer_ detect reallocation
  // of a freed node to a different subscriber in the window between collect and send.
  struct Pending {
    ehCoapObserver *observer;
    ehCoapResource *resource;
  };
  // Collected in batches; a resource can have more observers than one batch holds. Each observer is stamped with
  // this round under the lock, so a later batch neither repeats nor misses one when the list changes in between.
  Pending pending[USE_COAP_SERVER_MAX_CLIENTS];
  const uint32_t round = ++this->notify_round_;
  size_t total = 0;
  size_t pending_count;
  do {
    pending_count = 0;
    {
      LockGuard lock(this->lock_);
      for (ehCoapObserver *obs = this->active_observers_; obs != nullptr && pending_count < USE_COAP_SERVER_MAX_CLIENTS;
           obs = obs->next) {
        if (obs->resource == resource && obs->notify_round != round) {
          obs->notify_round = round;
          pending[pending_count++] = {obs, obs->resource};
        }
      }
    }
    for (size_t i = 0; i < pending_count; i++)
      this->handle_observer_(pending[i].observer, pending[i].resource, payload, payload_len);
    total += pending_count;
  } while (pending_count == USE_COAP_SERVER_MAX_CLIENTS);
  // Logged outside lock_: on the main loop the log callback runs at once and takes lock_
  ESP_LOGV(TAG, "Notified %u observers: /%s", (unsigned) total, resource->path);
}

void CoapServerOT::on_entity_update(EntityBase *entity) {
  if (entity->is_internal())
    return;
  ehCoapResource *resource = nullptr;
  for (size_t i = 0; i < this->resources_.size(); i++) {
    if (this->resources_[i].entity == entity && this->resources_[i].observable) {
      resource = &this->resources_[i];
      break;
    }
  }
  if (resource == nullptr)
    return;
  ESP_LOGV(TAG, "On Update: /%s", resource->path);
  uint8_t payload_buffer[COAP_PAYLOAD_MAX_SIZE];
  size_t payload_len = this->cbor_output_(payload_buffer, COAP_PAYLOAD_MAX_SIZE, resource->entity, resource->type);
  if (payload_len == 0) {
    ESP_LOGW(TAG, "cbor encode failed, skip notifications");
    return;
  }
  this->notify_observers_(resource, payload_buffer, payload_len);
}

#ifdef USE_COAP_OSCORE

void CoapServerOT::send_oscore_refusal_(otMessage *response, otMessage *message, const otMessageInfo *message_info,
                                        const OscoreRequestInfo &req_info) {
  if (response == nullptr)
    response = otCoapNewMessage(this->instance_, nullptr);
  if (response == nullptr)
    return;
  otError error = OT_ERROR_NONE;
  if (req_info.echo_required) {
    uint8_t opt[16];
    uint8_t opt_len = 0;
    uint8_t ciphertext[3 + OSCORE_ECHO_LEN + OSCORE_TAG_LEN];
    size_t cipher_len = this->oscore_protect_echo_challenge_(req_info, ciphertext, sizeof(ciphertext), opt, &opt_len);
    if (cipher_len > 0) {
      // The 4.01 is inside; a protected response's outer code is 2.04 (RFC 8613 §4.2)
      SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CHANGED));
      SuccessOrExit(error = otCoapMessageAppendOption(response, 9, opt_len, opt));
      SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
      SuccessOrExit(error = otMessageAppend(response, ciphertext, static_cast<uint16_t>(cipher_len)));
      SuccessOrExit(error = otCoapSendResponse(this->instance_, response, message_info));
      return;
    }
  }
  SuccessOrExit(error =
                    otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_UNAUTHORIZED));
  SuccessOrExit(error = otCoapSendResponse(this->instance_, response, message_info));
  return;
exit:
  otMessageFree(response);
}

bool CoapServerOT::oscore_unprotect_request_(otMessage *message, const ehCoapResource *resource, uint8_t *plaintext,
                                             size_t plaintext_buf_len, size_t *plaintext_len,
                                             OscoreRequestInfo *req_info) {
  *plaintext_len = 0;
  if (resource->oscore_exempt)
    return true;

  otCoapOptionIterator iter;
  otCoapOptionIteratorInit(&iter, message);
  const otCoapOption *oscore_opt = otCoapOptionIteratorGetFirstOptionMatching(&iter, 9);
  if (oscore_opt == nullptr) {
    ESP_LOGW(TAG, "OSCORE: request on protected resource /%s without OSCORE option", resource->mUriPath);
    return false;
  }
  uint8_t opt_val[32];
  uint16_t opt_len = oscore_opt->mLength;
  if (opt_len > sizeof(opt_val)) {
    ESP_LOGW(TAG, "OSCORE: option value too long (%u bytes)", opt_len);
    return false;
  }
  if (opt_len > 0)
    otCoapOptionIteratorGetOptionValue(&iter, opt_val);

  uint16_t msg_offset = otMessageGetOffset(message);
  uint16_t ciphertext_len = otMessageGetLength(message) - msg_offset;
  if (ciphertext_len == 0 || ciphertext_len > 256) {
    ESP_LOGW(TAG, "OSCORE: unexpected ciphertext length %u", ciphertext_len);
    return false;
  }
  uint8_t ciphertext[256];
  otMessageRead(message, msg_offset, ciphertext, ciphertext_len);

  return this->oscore_unprotect_core_(opt_val, (uint8_t) opt_len, ciphertext, ciphertext_len, plaintext,
                                      plaintext_buf_len, plaintext_len, req_info);
}

#endif  // USE_COAP_OSCORE

#ifdef USE_LOGGER

// static handler
void CoapServerOT::handle_logs_request(void *context, otMessage *message, const otMessageInfo *message_info) {
  ehCoapResource *resource = static_cast<ehCoapResource *>(context);
  CoapServerOT *self = resource->server;
  otInstance *instance = self->instance_;

  otError error = OT_ERROR_NONE;
  otMessage *response = nullptr;

  self->touch_client_(*message_info);

#ifdef USE_COAP_OSCORE
  uint8_t oscore_plain[256];
  size_t oscore_plain_len = 0;
  OscoreRequestInfo oscore_req_info{};
  if (!self->oscore_unprotect_request_(message, resource, oscore_plain, sizeof(oscore_plain), &oscore_plain_len,
                                       &oscore_req_info)) {
    self->send_oscore_refusal_(nullptr, message, message_info, oscore_req_info);
    return;
  }
  const bool oscore_protected = (oscore_plain_len > 0);
  if ((oscore_protected ? static_cast<otCoapCode>(oscore_plain[0]) : otCoapMessageGetCode(message)) != OT_COAP_CODE_GET)
    return;
#else
  if (otCoapMessageGetCode(message) != OT_COAP_CODE_GET)
    return;
#endif

  response = otCoapNewMessage(instance, nullptr);
  if (response == nullptr)
    return;

  uint8_t observe = self->observe_(message);
  ehCoapObserver *observer = nullptr;

  if (observe == 0) {
    bool is_con = (otCoapMessageGetType(message) == OT_COAP_TYPE_CONFIRMABLE);
    if (self->get_subscription_confirm() != is_con) {
      SuccessOrExit(error =
                        otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_BAD_REQUEST));
      SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
      goto exit;
    }
    // Replace any stale observer from the same client IP
    {
      LockGuard lock(self->lock_);
      for (ehCoapObserver *stale = self->active_observers_; stale != nullptr; stale = stale->next) {
        if (stale->resource == resource &&
            otIp6IsAddressEqual(&stale->message_info.mPeerAddr, &message_info->mPeerAddr)) {
          self->free_observer_(stale);
          break;
        }
      }
    }
    otCoapToken token;
    SuccessOrExit(error = otCoapMessageReadToken(message, &token));
    observer = self->new_observer_(resource, *message_info, token, otCoapMessageGetType(message));
  } else if (observe == 1) {
    ehCoapObserver *obs = self->get_observer_(message, message_info);
    if (obs != nullptr) {
      LockGuard lock(self->lock_);
      self->free_observer_(obs);
    }
  }

  static constexpr uint8_t EMPTY_CBOR_ARRAY[] = {0x80};  // CBOR [] — no current state to return
#ifdef USE_COAP_OSCORE
  if (oscore_protected) {
    if (observer != nullptr) {
      // Notifications use the registering request in their AAD
      LockGuard lock(self->lock_);
      memcpy(observer->oscore_req_piv, oscore_req_info.piv, oscore_req_info.piv_len);
      observer->oscore_req_piv_len = oscore_req_info.piv_len;
      memcpy(observer->oscore_req_kid, oscore_req_info.kid, oscore_req_info.kid_len);
      observer->oscore_req_kid_len = oscore_req_info.kid_len;
    }
    uint8_t inner[sizeof(EMPTY_CBOR_ARRAY) + 4];
    size_t inner_len = oscore_build_inner_cbor(0x45, EMPTY_CBOR_ARRAY, sizeof(EMPTY_CBOR_ARRAY), inner, sizeof(inner));
    uint8_t ciphertext[sizeof(inner) + OSCORE_TAG_LEN];
    size_t cipher_len =
        self->oscore_protect_response_(inner, inner_len, oscore_req_info, false, ciphertext, sizeof(ciphertext));
    if (cipher_len == 0) {
      SuccessOrExit(
          error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_INTERNAL_ERROR));
      SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
      goto exit;
    }
    // Outer code 2.05 when the reply carries Observe, otherwise 2.04 (RFC 8613 §4.1.3.5)
    SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message),
                                                    observer != nullptr ? OT_COAP_CODE_CONTENT : OT_COAP_CODE_CHANGED));
    if (observer != nullptr)
      SuccessOrExit(error = otCoapMessageAppendObserveOption(response, observer->observe_serial++));
    SuccessOrExit(error = otCoapMessageAppendOption(response, 9, 0, nullptr));  // OSCORE option, empty
    SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
    SuccessOrExit(error = otMessageAppend(response, ciphertext, (uint16_t) cipher_len));
    SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));
    goto exit;
  }
#endif  // USE_COAP_OSCORE
  SuccessOrExit(error = otCoapMessageInitResponse(response, message, response_type(message), OT_COAP_CODE_CONTENT));
  if (observer != nullptr)
    SuccessOrExit(error = otCoapMessageAppendObserveOption(response, observer->observe_serial++));
  SuccessOrExit(error = otCoapMessageAppendContentFormatOption(response, OT_COAP_OPTION_CONTENT_FORMAT_CBOR));
  SuccessOrExit(error = otCoapMessageSetPayloadMarker(response));
  SuccessOrExit(error = otMessageAppend(response, EMPTY_CBOR_ARRAY, sizeof(EMPTY_CBOR_ARRAY)));
  SuccessOrExit(error = otCoapSendResponse(instance, response, message_info));

exit:
  if (error != OT_ERROR_NONE) {
    ESP_LOGE(TAG, "coap logs response error %d: %s", error, otThreadErrorToString(error));
    if (response != nullptr)
      otMessageFree(response);
  }
}  // handle_logs_request

void CoapServerOT::on_log(uint8_t level, const char *tag, const char *message, size_t message_len) {
  {
    LockGuard guard(this->lock_);
    bool found = false;
    for (ehCoapObserver *obs = this->active_observers_; obs != nullptr; obs = obs->next) {
      if (obs->resource == this->logs_resource_) {
        found = true;
        break;
      }
    }
    if (!found)
      return;
  }
  this->log_append_entry_(level, tag, message, message_len);
}

void CoapServerOT::flush_logs_() {
  uint8_t payload[LOG_BUF_SIZE];
  size_t payload_len = this->take_log_payload_(payload);
  if (payload_len > 0)
    this->notify_observers_(this->logs_resource_, payload, payload_len);
  this->schedule_log_flush_();
}

void CoapServerOT::schedule_log_flush_() {
  // The poll period can change at run time, so the flush follows it
  const uint32_t flush_ms = std::max(otLinkGetPollPeriod(this->instance_), (uint32_t) 1000);
  if (flush_ms == this->log_flush_ms_)
    return;
  this->log_flush_ms_ = flush_ms;
  this->set_interval(LOG_FLUSH_ID, flush_ms, [this]() { this->flush_logs_(); });
}

#endif  // USE_LOGGER

}  // namespace esphome::coap_server
#endif  // USE_COAP_SERVER_OPENTHREAD
