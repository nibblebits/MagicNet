#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "magicnet/magicnet.h"

struct magicnet_program *magicnet_program_new(void);
void magicnet_program_free(struct magicnet_program *);
void magicnet_chain_downloader_remove_hash(struct magicnet_chain_downloader *, struct block *);
void magicnet_chain_downloader_free_general_data(struct magicnet_chain_downloader *);
int magicnet_council_stream_read_certificate_transfer(struct buffer *, struct council_certificate_transfer *);
void magicnet_council_certificate_transfer_free_data(struct council_certificate_transfer *);

int magicnet_log(const char *format, ...) { return 0; }
int magicnet_important(const char *format, ...) { return 0; }
int magicnet_error(const char *format, ...) { return 0; }
int magicnet_bug(const char *format, ...) { return 0; }
void magicnet_log_initialize(void) {}

static void *produce_events(void *private)
{
    struct magicnet_client *client = private;
    struct magicnet_event event = {.type = MAGICNET_EVENT_TYPE_TEST};
    for (int i = 0; i < 1000; i++) assert(magicnet_client_push_event(client, &event) == 0);
    return NULL;
}
static void *consume_events(void *private)
{
    struct magicnet_client *client = private;
    for (int i = 0; i < 1000; i++)
    {
        struct magicnet_event *event = NULL;
        while (magicnet_client_pop_event(client, &event) < 0) usleep(100);
        assert(event && event->type == MAGICNET_EVENT_TYPE_TEST);
        magicnet_event_release(event);
    }
    return NULL;
}
static void test_event_queue(void)
{
    struct magicnet_shared_mutex_obj *shared = magicnet_client_new();
    assert(shared);
    struct magicnet_client *client = magicnet_client_shared_hold(shared);
    assert(client);
    pthread_t producers[4], consumers[4];
    for (int i = 0; i < 4; i++)
    {
        assert(pthread_create(&producers[i], NULL, produce_events, client) == 0);
        assert(pthread_create(&consumers[i], NULL, consume_events, client) == 0);
    }
    for (int i = 0; i < 4; i++)
    {
        assert(pthread_join(producers[i], NULL) == 0);
        assert(pthread_join(consumers[i], NULL) == 0);
    }
    assert(magicnet_client_total_known_events(client) == 0);
    struct magicnet_event event = {.type = MAGICNET_EVENT_TYPE_TEST};
    assert(magicnet_client_push_event(client, &event) == 0);
    struct magicnet_program *program = magicnet_program_new();
    assert(program);
    program->client = shared; // Transfer the original owner to the program.
    assert(magicnet_has_queued_events(program));
    struct magicnet_event *next = magicnet_next_event(program);
    assert(next && next->type == MAGICNET_EVENT_TYPE_TEST);
    magicnet_event_release(next);
    assert(!magicnet_has_queued_events(program));
    magicnet_client_shared_release(shared); // Temporary owner held above.
    magicnet_program_free(program);
}

static void test_downloader_hash_removal(void)
{
    struct magicnet_chain_downloader *downloader = magicnet_chain_downloader_download(NULL);
    assert(downloader);
    struct magicnet_chain_downloader_hash_to_download *first = calloc(1, sizeof(*first));
    struct magicnet_chain_downloader_hash_to_download *second = calloc(1, sizeof(*second));
    assert(first && second);
    memset(first->hash, 'a', SHA256_STRING_LENGTH - 1);
    memset(second->hash, 'b', SHA256_STRING_LENGTH - 1);
    vector_push(downloader->hashes_to_download, &first);
    vector_push(downloader->hashes_to_download, &second);
    struct block block = {0};
    memcpy(block.hash, second->hash, sizeof(block.hash));
    magicnet_chain_downloader_remove_hash(downloader, &block);
    assert(vector_count(downloader->hashes_to_download) == 1);
    assert(vector_peek_ptr_at(downloader->hashes_to_download, 0) == first);
    magicnet_chain_downloader_free_general_data(downloader);
    free(downloader);
}

static struct magicnet_council_certificate *new_certificate(void)
{
    struct magicnet_council_certificate *certificate = calloc(1, sizeof(*certificate));
    assert(certificate);
    certificate->signed_data.expires_at = 456;
    certificate->signed_data.valid_from = 123;
    return certificate;
}
static void test_certificate_decoding(void)
{
    struct magicnet_council_certificate *certificate = new_certificate();
    struct magicnet_council_certificate *rejected = NULL;
    struct key owner = {0};
    assert(magicnet_council_certificate_self_transfer(certificate, &rejected, &owner, 123, 456) < 0);
    assert(!rejected);
    certificate->signed_data.transfer.total_voters = 1;
    certificate->signed_data.transfer.voters = calloc(1, sizeof(struct council_certificate_transfer_vote));
    assert(certificate->signed_data.transfer.voters);
    certificate->signed_data.transfer.voters[0].voter_certificate = new_certificate();
    struct buffer *encoded = buffer_create();
    assert(encoded && magicnet_council_stream_write_certificate(encoded, certificate) >= 0);
    struct magicnet_council_certificate *decoded = NULL;
    assert(magicnet_council_stream_alloc_and_read_certificate(encoded, &decoded) >= 0);
    assert(decoded && decoded->signed_data.expires_at == 456 && decoded->signed_data.valid_from == 123);
    assert(decoded->signed_data.transfer.total_voters == 1);
    assert(decoded->signed_data.transfer.voters[0].voter_certificate);
    magicnet_council_certificate_free(decoded);
    magicnet_council_certificate_free(certificate);
    buffer_free(encoded);

    // A recursive transfer history must fail before exhausting the C stack.
    certificate = new_certificate();
    struct magicnet_council_certificate *tail = certificate;
    for (int i = 0; i < 66; i++)
    {
        tail->signed_data.transfer.certificate = new_certificate();
        tail = tail->signed_data.transfer.certificate;
    }
    encoded = buffer_create();
    assert(magicnet_council_stream_write_certificate(encoded, certificate) >= 0);
    decoded = NULL;
    assert(magicnet_council_stream_alloc_and_read_certificate(encoded, &decoded) < 0 && !decoded);
    magicnet_council_certificate_free(certificate);
    buffer_free(encoded);

    for (int i = 0; i < 2; i++)
    {
        encoded = buffer_create();
        struct key owner = {0};
        assert(buffer_write_int(encoded, 0) >= 0);
        assert(buffer_write_bytes(encoded, &owner, sizeof(owner)) >= 0);
        assert(buffer_write_long(encoded, i ? LONG_MAX : -1) >= 0);
        struct council_certificate_transfer transfer = {0};
        assert(magicnet_council_stream_read_certificate_transfer(encoded, &transfer) < 0);
        assert(!transfer.voters);
        magicnet_council_certificate_transfer_free_data(&transfer);
        buffer_free(encoded);
    }
}

int main(void)
{
    test_event_queue();
    test_downloader_hash_removal();
    test_certificate_decoding();
    puts("Event, downloader, and certificate parser regression tests passed");
    return 0;
}
