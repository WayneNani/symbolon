package space.symbolon.android.core

import java.io.File
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.serializer
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The classes of Backend.kt read every JSON document of the core: mobile/testdata/samples.json has each one twice, with every
 * field set and with none (TestSamples in mobile writes it).
 */
class SamplesTest {
    private val samples = Json.parseToJsonElement(File("../../mobile/testdata/samples.json").readText()).jsonObject

    /** The class of each document, by the methods of the core that return it or the name of the draft. */
    private val classes: Map<String, KSerializer<*>> = mapOf(
        "Account" to serializer<Account>(),
        "AccountFork" to serializer<AccountFork>(),
        "AccountHistory" to serializer<AccountHistory>(),
        "AddAttachment" to serializer<AttachmentInfo>(),
        "AddContact MeetApplicant" to serializer<Contact>(),
        "AgentChoices" to serializer<List<AgentChoice>>(),
        "AgentRequests" to serializer<AgentRequests>(),
        "AgentSecretView" to serializer<AgentSecretInfo>(),
        "Agents" to serializer<List<AgentInfo>>(),
        "Alerts" to serializer<List<Alert>>(),
        "ApproveProposal RemoveMember ResolveLogFork SetMemberRole" to serializer<Approval>(),
        "AutofillCandidates" to serializer<List<Candidate>>(),
        "BrokenChain" to serializer<BrokenChain?>(),
        "CheckContact" to serializer<ContactCheck>(),
        "ConfirmAccount ConfirmRecoveryCodes" to serializer<CodeCheck>(),
        "Contacts" to serializer<List<Contact>>(),
        "CreateRequestLink CreateShareLink" to serializer<CreatedLink>(),
        "DeleteAccount" to serializer<Deletion>(),
        "Diff" to serializer<List<DiffEntry>>(),
        "Emergency" to serializer<EmergencyView>(),
        "EndBreakGlass UnshareVault" to serializer<List<ExposedItem>>(),
        "FindPasskeys" to serializer<PasskeyOffer?>(),
        "FinishIdPLogin" to serializer<IdpLoginResult>(),
        "History" to serializer<History>(),
        "IdPOrgs" to serializer<List<IdpOrg>>(),
        "Item" to serializer<ItemDetail>(),
        "ItemDraft" to serializer<ItemDraft>(),
        "JoinOrg" to serializer<OrgJoined>(),
        "ListItems" to serializer<List<ItemSummary>>(),
        "ListTrash" to serializer<List<TrashedItem>>(),
        "LogFork" to serializer<LogFork>(),
        "Offer" to serializer<PasskeyCreationOffer>(),
        "OrgDetails" to serializer<OrgView>(),
        "Orgs" to serializer<List<Org>>(),
        "Overview" to serializer<Overview>(),
        "OwnAccessRequests" to serializer<List<OwnAccessRequest>>(),
        "PlanTransfer" to serializer<TransferPlan>(),
        "PlanTrash" to serializer<TrashPlan>(),
        "PreviewDeviceRemoval" to serializer<DeviceRemoval>(),
        "PreviewUnshare" to serializer<RemovalPreview>(),
        "PushConfig" to serializer<PushConfig>(),
        "ReceivePairing ReceivePairingQR" to serializer<PairingRequestInfo>(),
        "RequestInbox" to serializer<List<RequestInbox>>(),
        "RequestLinkDraft" to serializer<RequestDraft>(),
        "RequestLinks" to serializer<List<RequestLinkInfo>>(),
        "Reupload" to serializer<Reuploaded>(),
        "SecurityReport" to serializer<SecurityReport>(),
        "Settings" to serializer<Settings>(),
        "ShareLinkDraft" to serializer<ShareDraft>(),
        "ShareLinks" to serializer<List<ShareLinkInfo>>(),
        "SignInPlaces" to serializer<List<Place>>(),
        "SyncNow SyncStatus" to serializer<SyncStatus>(),
        "TransferItems" to serializer<TransferResult>(),
        "Transparency" to serializer<Transparency>(),
        "TrashItems" to serializer<TrashResult>(),
        "VaultAccess" to serializer<VaultAccess>(),
        "VaultReads" to serializer<List<VaultRead>>(),
        "VaultRelease" to serializer<VaultRelease>(),
        "WaitingVaults" to serializer<WaitingPage>(),
    ).flatMap { (names, s) -> names.split(" ").map { it to s } }.toMap()

    @Test
    fun everyDocumentIsRead() {
        assertEquals(samples.keys, classes.keys)
        for ((name, serializer) in classes) {
            val (full, bare) = samples.getValue(name).jsonArray
            GoBackend.JSON.decodeFromJsonElement(serializer, full)
            // No attachment comes only with an error, and the app reads no drafts.
            if (name != "AddAttachment" && !name.endsWith("Draft")) GoBackend.JSON.decodeFromJsonElement(serializer, bare)
        }
        // A property with a default would hide another name in the core. These are in other documents with the same class.
        assertEquals(
            setOf("LogFork.readmitted.type", "LogFork.suspect.type", "PreviewUnshare.changes.type", "VaultRelease.changes.type",
                "VaultAccess.candidates.role", "VaultAccess.candidates.until", "VaultAccess.groups.people.role",
                "VaultAccess.groups.people.until"),
            classes.flatMap { (name, s) -> missing(name, s.descriptor, samples.getValue(name).jsonArray[0]) }.toSet(),
        )
    }

    /** The properties of a class that its document [e] does not have. */
    private fun missing(path: String, d: SerialDescriptor, e: JsonElement): List<String> = when {
        d.kind == StructureKind.LIST -> missing(path, d.getElementDescriptor(0), e.jsonArray[0])
        d.kind != StructureKind.CLASS || d.isInline -> emptyList()
        else -> (0 until d.elementsCount).flatMap { i ->
            val name = "$path.${d.getElementName(i)}"
            e.jsonObject[d.getElementName(i)]?.let { missing(name, d.getElementDescriptor(i), it) } ?: listOf(name)
        }
    }

    /** What the app derives from a document, as far as the fake backend does not. */
    @Test
    fun answersKnowTheirRequest() {
        val inbox = GoBackend.JSON.decodeFromJsonElement(serializer<List<RequestInbox>>(), samples.getValue("RequestInbox").jsonArray[0])
        val a = inbox[0].answers[0]
        assertEquals(listOf("x", "x", "x", true, 1), listOf(a.requestId, a.purpose, a.vaultName, a.writable, a.duplicateOf))
    }

    @Test
    fun aDraftNamesEveryProperty() {
        val d = ShareDraft(listOf("0.1"), urls = true, notes = false, expiresHours = 24, maxViews = 1, password = "geheim")
        assertEquals("""{"fieldIds":["0.1"],"urls":true,"notes":false,"expiresHours":24,"maxViews":1,"allowPrivateKey":false,"email":null}""",
            GoBackend.JSON.encodeToString(d))
    }
}
