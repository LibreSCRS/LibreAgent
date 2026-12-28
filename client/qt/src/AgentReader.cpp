// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/AgentClient/AgentReader.h>

#include <LibreSCRS/AgentClient/AgentClient.h>

#include "PropertyReread.h"
#include "TransportSeam.h"

#include <QTimer>

#include <tuple>

namespace LibreSCRS::AgentClient {

// The lifted live-proxy property discipline, verbatim behind the seam:
//   - NO ctor full fetch: AgentClient::addReader always calls primeFrom()
//     right after construction with the full property map from discovery, and
//     the first prime asks for the one read below.
//   - The transport ships full new values in the `changed` map, so they apply
//     directly — no per-property round-trips. Only a property the transport
//     declared stale WITHOUT a value (`invalidated`) triggers the single
//     asynchronous full refresh.
//   - The generation counter keeps a stale in-flight fetch from clobbering
//     newer state, and a fetch superseded by a direct apply re-issues itself
//     so the invalidated property still converges.
//   - ONE refresh after the first prime. The agent announces a reader empty and
//     tells its card in a PropertiesChanged of its own, which can precede the
//     D-Bus match rule and never arrive; reading the properties after
//     subscribing catches it. Failed, it is asked again, detail::kRereads times
//     at most. The socket delivers changes in order on one stream and would not
//     need it; the read is harmless there.
struct AgentReader::Private final : public PropertyListener
{
    AgentReader* q;
    TransportSeam* transport;
    AgentClient* client;
    QString id;

    /// Version counter for the cached properties. Every direct apply
    /// (primeFrom / a changed map) and every new refresh request bumps it; a
    /// fetched reply whose captured generation no longer matches is stale
    /// (newer state landed while it was in flight) and is discarded.
    quint64 propsGeneration = 0;
    /// The single in-flight refresh token, or 0.
    quint64 fetchToken = 0;
    quint64 fetchGeneration = 0;

    QString name;
    QString model;
    ReaderInterface iface = ReaderInterface::Unknown;
    bool hasCard = false;
    QString cardId;

    // primeFrom has run once: the first prime is the one that refreshes.
    bool primed = false;
    // Reads still allowed after a failed one, until one succeeds.
    int rereadsLeft = 0;
    QTimer rereadTimer;

    Private(AgentReader* owner, TransportSeam* t, AgentClient* c, QString objectId)
        : q(owner), transport(t), client(c), id(std::move(objectId))
    {
        rereadTimer.setSingleShot(true);
        QObject::connect(&rereadTimer, &QTimer::timeout, q, [this]() { refreshAll(); });
    }

    /// Apply a property subset (from `changed`, a full fetch, or discovery)
    /// onto the cached fields and say whether any of them moved. Keys are the
    /// canonical seam vocabulary.
    bool applyProps(const QVariantMap& props)
    {
        const auto fields = [this]() { return std::tuple(name, model, iface, hasCard, cardId); };
        const auto before = fields();
        if (props.contains(QStringLiteral("Name"))) {
            name = props.value(QStringLiteral("Name")).toString();
        }
        if (props.contains(QStringLiteral("Model"))) {
            model = props.value(QStringLiteral("Model")).toString();
        }
        if (props.contains(QStringLiteral("Interface"))) {
            // Append-only vocabulary: a token this build does not know is
            // Unknown, never a guess.
            iface = LibreSCRS::Agent::Wire::readerInterfaceFromToken(
                        props.value(QStringLiteral("Interface")).toString().toStdString())
                        .value_or(ReaderInterface::Unknown);
        }
        if (props.contains(QStringLiteral("HasCard"))) {
            hasCard = props.value(QStringLiteral("HasCard")).toBool();
        }
        if (props.contains(QStringLiteral("Card"))) {
            cardId = props.value(QStringLiteral("Card")).toString();
        }
        return fields() != before;
    }

    /// Non-blocking full-property refresh (after the first prime, and the
    /// `invalidated` fallback). Supersedes any refresh still in flight (only the
    /// newest snapshot request may apply); the reply lands on this object's
    /// thread.
    void refreshAll()
    {
        fetchGeneration = ++propsGeneration;
        fetchToken = transport->requestProperties(id, ObjectKind::Reader, this);
    }

    void onPropertiesChanged(const QVariantMap& changed, const QStringList& invalidated) override
    {
        // Direct apply is the newest known state: bump the generation so a
        // fetch still in flight cannot clobber it when its older reply lands.
        ++propsGeneration;
        applyProps(changed);
        if (!invalidated.isEmpty()) {
            refreshAll();
        }
        Q_EMIT q->changed();
    }

    void onPropertiesFetched(quint64 token, const std::optional<QVariantMap>& properties) override
    {
        if (token != fetchToken) {
            return; // superseded by a newer refresh — its reply drives us
        }
        fetchToken = 0;
        if (fetchGeneration != propsGeneration) {
            // Stale: a DIRECT apply raced this refresh with no successor fetch
            // behind it — the invalidated property that motivated this fetch
            // has not converged. Re-issue under the newest generation so it
            // does; otherwise it would keep its pre-invalidation value until
            // the next unrelated signal.
            refreshAll();
            return;
        }
        if (!properties) {
            // Fetch failed or timed out — leave cached values.
            if (rereadsLeft > 0) {
                const int wait = detail::rereadWaitMs(rereadsLeft);
                --rereadsLeft;
                rereadTimer.start(wait);
            }
            return;
        }
        rereadsLeft = 0;
        rereadTimer.stop();
        if (applyProps(*properties)) {
            Q_EMIT q->changed();
        }
    }
};

AgentReader::AgentReader(TransportSeam* transport, AgentClient* client, const QString& id, QObject* parent)
    : QObject(parent), d(std::make_unique<Private>(this, transport, client, id))
{
    transport->subscribeProperties(id, ObjectKind::Reader, d.get());
}

AgentReader::~AgentReader()
{
    d->transport->unsubscribeProperties(d->id, d.get());
}

QString AgentReader::id() const
{
    return d->id;
}

QString AgentReader::name() const
{
    return d->name;
}

QString AgentReader::model() const
{
    return d->model.isEmpty() ? d->name : d->model;
}

ReaderInterface AgentReader::interface() const
{
    return d->iface;
}

bool AgentReader::hasCard() const
{
    return d->hasCard;
}

QString AgentReader::cardId() const
{
    return d->cardId;
}

AgentCard* AgentReader::card() const
{
    return d->cardId.isEmpty() ? nullptr : d->client->card(d->cardId);
}

void AgentReader::primeFrom(const QVariantMap& reader1Props)
{
    // Discovery-fresh data: bump the generation so a fetch still in flight
    // cannot overwrite this newer state when its older reply lands.
    ++d->propsGeneration;
    d->applyProps(reader1Props);
    if (!d->primed) {
        d->primed = true;
        d->rereadsLeft = detail::kRereads;
        d->refreshAll(); // a change may have been sent before the subscription
    }
}

} // namespace LibreSCRS::AgentClient
