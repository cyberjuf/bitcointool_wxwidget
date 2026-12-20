#include "../bitcoin.xpm"
#include "mainframe.h"
#include <wx/filedlg.h>
#include <wx/artprov.h>
#include <wx/sound.h>
#include <wx/filename.h>
#include <wx/stdpaths.h>
#include <wx/statbmp.h>
#include <wx/wfstream.h>
#include <wx/wx.h>
#include <cstdio>
#include <regex>
#include <curl/curl.h>
// #include "maindef.h"
enum
{
    Menu_Help_About = wxID_ABOUT,
    Gen_Button = wxID_HIGHEST + 1,
    Save_Button,
    Load_WIF_Button,
    Sign_Message_Button,
    Verify_Message_Button,
    Sign_Address_Format,
    Brain_Wallet_Text,
    Check_Value_Button
};

wxBEGIN_EVENT_TABLE(Mainframe, wxFrame)
    EVT_MENU(Menu_Help_About, Mainframe::OnAbout)
    EVT_BUTTON(Gen_Button, Mainframe::OnGenButtonClicked)
    EVT_BUTTON(Save_Button, Mainframe::OnSaveAs)
    EVT_BUTTON(Load_WIF_Button, Mainframe::OnLoadWIF)
    EVT_BUTTON(Sign_Message_Button, Mainframe::OnSignMessage)
    EVT_BUTTON(Verify_Message_Button, Mainframe::OnVerifyMessage)
    EVT_CHOICE(Sign_Address_Format, Mainframe::OnAddressFormat)
    EVT_TEXT(Brain_Wallet_Text, Mainframe::OnTextEdit)
    EVT_BUTTON(Check_Value_Button, Mainframe::OnCheckValue)
wxEND_EVENT_TABLE()

static void PlayBalanceSound(const wxString& filename)
{
    const wxString soundPath = wxFileName(wxStandardPaths::Get().GetExecutablePath())
                                   .GetPathWithSep() + filename;
    if (!wxSound::Play(soundPath, wxSOUND_ASYNC))
        wxBell();
}

static void PlayDing() { PlayBalanceSound("ding.wav"); }
static void PlayAlert() { PlayBalanceSound("alert.wav"); }

Mainframe::Mainframe(const wxString& title)
: wxFrame(nullptr, wxID_ANY, title, wxDefaultPosition, wxDefaultSize,
          wxDEFAULT_FRAME_STYLE & ~wxRESIZE_BORDER)
{
    SetIcon(wxICON(bitcoin));

    wxMenu* helpMenu = new wxMenu;
    helpMenu->Append(Menu_Help_About, "&About\tF1", "About BTCAddress");

    wxMenuBar* menuBar = new wxMenuBar(wxMB_DOCKABLE);
    menuBar->Append(helpMenu, "&Help");
    SetMenuBar(menuBar);
    wxNotebook* notebook = new wxNotebook(this, wxID_ANY);
    wxPanel* panel = new wxPanel(notebook);
    wxPanel* signPanel = new wxPanel(notebook);
    notebook->AddPage(panel, "Main", true);
    notebook->AddPage(signPanel, "Sign / Verify", false);
    wxBoxSizer* frameSizer = new wxBoxSizer(wxVERTICAL);
    frameSizer->Add(notebook, 1, wxEXPAND);
    SetSizer(frameSizer);
    SetClientSize(820, 540);
    new wxButton(panel, Gen_Button, "Gen New Address",
                 wxPoint(500, 240), wxSize(290, 50));
    new wxButton(panel, Save_Button, "Save File",
                 wxPoint(200, 240), wxSize(290, 50));

    wxArrayString choices;
    choices.Add("Main Network (Bitcoin)");
    choices.Add("Test Network (Bitcoin)");
    choices.Add("DogeCoin");
    netchoice =
        new wxChoice(panel, wxID_ANY, wxPoint(10, 240), wxSize(170, 50), choices);
    netchoice->Select(0);

    new wxStaticText(panel, wxID_ANY, "Lagacy Address", wxPoint(10, 10), wxSize(150, 35));
    lagacyAddr = new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 10),
                                wxSize(500, 30), wxTE_READONLY);
    new wxStaticText(panel, wxID_ANY, "Sigwit Address", wxPoint(10, 55), wxSize(150, 35));
    segwitAddr = new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 55),
                                wxSize(500, 30), wxTE_READONLY);
    new wxStaticText(panel, wxID_ANY, "Bech32 Address", wxPoint(10, 100), wxSize(150, 35));
    bech32Addr = new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 100),
                                wxSize(500, 35), wxTE_READONLY);
    new wxStaticText(panel, wxID_ANY, "Privatekey Base58 ", wxPoint(10, 145), wxSize(150, 35));
    privkeyBase58 = new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 145),
                                   wxSize(500, 35), wxTE_READONLY);
    new wxStaticText(panel, wxID_ANY, "WIF Privatekey ", wxPoint(10, 190), wxSize(150, 35));
    privkeyWIF = new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 190),
                                wxSize(500, 35));
    new wxButton(panel, Load_WIF_Button, "Use WIF",
                 wxPoint(670, 190), wxSize(120, 35));

    new wxStaticText(panel, wxID_ANY, "Brain Wallet", wxPoint(10, 300), wxSize(150, 35));
    brainTextCtl =
        new wxTextCtrl(panel, Brain_Wallet_Text, "", wxPoint(160, 300), wxSize(500, 35));
    brainTextCtl->SetFocus();
    checkValueButton = new wxButton(panel, Check_Value_Button, "Check Value",
                                    wxPoint(10, 355), wxSize(180, 40));

    new wxStaticText(signPanel, wxID_ANY, "Message to sign", wxPoint(10, 20), wxSize(140, 30));
    signMessageCtl = new wxTextCtrl(signPanel, wxID_ANY, "", wxPoint(160, 15),
                                    wxSize(500, 75), wxTE_MULTILINE);
    wxButton* signButton = new wxButton(signPanel, Sign_Message_Button, "Sign Message",
                                        wxPoint(670, 30), wxSize(120, 45));
    signButton->SetBitmapLabel(
        wxArtProvider::GetBitmap(wxART_EDIT, wxART_BUTTON, wxSize(16, 16)));

    new wxStaticText(signPanel, wxID_ANY, "Address type", wxPoint(10, 115), wxSize(140, 30));
    wxArrayString addressFormats;
    addressFormats.Add("Legacy (P2PKH)");
    addressFormats.Add("SegWit (P2SH)");
    addressFormats.Add("Bech32 (P2WPKH)");
    signAddressFormat = new wxChoice(signPanel, Sign_Address_Format,
                                     wxPoint(160, 110), wxSize(220, 35), addressFormats);
    signAddressFormat->SetSelection(0);
    new wxStaticText(signPanel, wxID_ANY, "Signing address", wxPoint(10, 160), wxSize(140, 30));
    signAddressCtl = new wxTextCtrl(signPanel, wxID_ANY, "", wxPoint(160, 155),
                                    wxSize(630, 35));
    new wxStaticText(signPanel, wxID_ANY, "Base64 signature", wxPoint(10, 205), wxSize(140, 30));
    signatureOutputCtl = new wxTextCtrl(signPanel, wxID_ANY, "", wxPoint(160, 200),
                                        wxSize(500, 55), wxTE_MULTILINE);
    wxButton* verifyButton = new wxButton(signPanel, Verify_Message_Button, "Verify",
                                          wxPoint(670, 205), wxSize(120, 45));
    verifyButton->SetBitmapLabel(
        wxArtProvider::GetBitmap(wxART_TICK_MARK, wxART_BUTTON, wxSize(16, 16)));
    new wxStaticText(signPanel, wxID_ANY,
                     "Bitcoin message signatures use a legacy P2PKH address.",
                     wxPoint(10, 270), wxSize(600, 30));
    CreateStatusBar();
    // SetStatusText("Welcome to wxWidgets!");
    // wxLogMessage("Hello world from wxWidgets!");
    wxCommandEvent evt;
    OnGenButtonClicked(evt);
}

static size_t AppendHttpBody(char* data, size_t size, size_t count, void* context)
{
    std::string* body = static_cast<std::string*>(context);
    body->append(data, size * count);
    return size * count;
}

void Mainframe::OnCheckValue(wxCommandEvent& evt)
{
    (void)evt;
    if (netchoice->GetSelection() != 0)
    {
        PlayDing();
        wxMessageBox("mempool.space balance lookup supports Bitcoin mainnet addresses only.",
                     "Bitcoin address balances", wxOK | wxICON_WARNING, this);
        return;
    }
    const std::string addresses[3] = {lagacyAddr->GetValue().ToStdString(),
                                      segwitAddr->GetValue().ToStdString(),
                                      bech32Addr->GetValue().ToStdString()};
    const wxString labels[3] = {"Legacy", "SegWit", "Bech32"};
    long long balances[3] = {};
    bool failed[3] = {};
    checkValueButton->Disable();
    SetStatusText("Checking address balances with mempool.space...");

    CURL* curl = curl_easy_init();
    if (!curl)
    {
        checkValueButton->Enable();
        PlayDing();
        wxMessageBox("Could not initialize the network request.", "Bitcoin address balances",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    for (int i = 0; i < 3; ++i)
    {
        std::string body;
        const std::string url = "https://mempool.space/api/address/" + addresses[i];
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, AppendHttpBody);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "BTCwxwidget/1.0");
        const CURLcode result = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (result != CURLE_OK || status != 200)
        {
            failed[i] = true;
            continue;
        }
        const char* sections[] = {"chain_stats", "mempool_stats"};
        const char* fields[] = {"funded_txo_sum", "spent_txo_sum"};
        long long amounts[2][2] = {};
        bool valid = true;
        for (int section = 0; section < 2; ++section)
        {
            const std::regex sectionPattern(std::string("\\\"") + sections[section] + "\\\"\\s*:\\s*\\{([^}]*)\\}");
            std::smatch sectionMatch;
            if (!std::regex_search(body, sectionMatch, sectionPattern)) { valid = false; break; }
            const std::string sectionBody = sectionMatch[1].str();
            for (int field = 0; field < 2; ++field)
            {
                const std::regex fieldPattern(std::string("\\\"") + fields[field] + "\\\"\\s*:\\s*([0-9]+)");
                std::smatch fieldMatch;
                if (!std::regex_search(sectionBody, fieldMatch, fieldPattern)) { valid = false; break; }
                amounts[section][field] = std::stoll(fieldMatch[1].str());
            }
            if (!valid) break;
        }
        if (valid)
            balances[i] = amounts[0][0] - amounts[0][1] + amounts[1][0] - amounts[1][1];
        else
            failed[i] = true;
    }
    curl_easy_cleanup(curl);

    wxString report;
    long long total = 0;
    bool anyFailed = false;
    bool hasNonZeroBalance = false;
    for (int i = 0; i < 3; ++i)
    {
        report += labels[i] + " address:\n  " + wxString::FromUTF8(addresses[i]) + "\n  ";
        if (failed[i])
        {
            report += "Could not retrieve balance\n";
            anyFailed = true;
        }
        else
        {
            report += wxString::Format("%.8f BTC\n", balances[i] / 100000000.0);
            total += balances[i];
            if (balances[i] != 0)
                hasNonZeroBalance = true;
        }
    }
    report += wxString::Format(anyFailed ? "\nPartial total: %.8f BTC" :
                                           "\nCombined total: %.8f BTC",
                               total / 100000000.0);
    checkValueButton->Enable();
    SetStatusText("Address balance check complete.");
    if (hasNonZeroBalance)
        PlayAlert();
    else
        PlayDing();
    wxMessageBox(report, "Bitcoin address balances", wxOK | (anyFailed ? wxICON_WARNING : wxICON_INFORMATION), this);
}

void Mainframe::OnSignMessage(wxCommandEvent& evt)
{
    (void)evt;
    signatureOutputCtl->Clear();
    const std::string wif = privkeyWIF->GetValue().ToStdString();
    BTCtools signer;
    if (!signer.setKeyPairWIF(wif) || !mybtc.setKeyPairWIF(wif))
    {
        wxMessageBox("Enter a valid WIF private key before signing.",
                     "Signing failed", wxOK | wxICON_ERROR, this);
        return;
    }
    const int addressFormat = signAddressFormat->GetSelection();
    const std::string signingAddress = addressFormat == 1 ? signer.getSegwitAddress() :
                                       addressFormat == 2 ? signer.getBech32Address() :
                                                            signer.getLagacyAddress();
    if (signAddressCtl->GetValue().ToStdString() != signingAddress)
    {
        wxMessageBox("The signing address does not match the WIF key. Restore the derived address before signing.",
                     "Signing failed", wxOK | wxICON_ERROR, this);
        return;
    }
    netchoice->SetSelection(signer.network == CNETWORK::mainnet ? 0 :
                            signer.network == CNETWORK::testnet ? 1 : 2);
    DisplayBitcoinData();

    // Keep the wxString alive while its UTF-8 buffer is used; converting a
    // temporary GetValue() result leaves the buffer dangling.
    const wxString messageText = signMessageCtl->GetValue();
    const wxScopedCharBuffer utf8 = messageText.utf8_str();
    if (!utf8.data() && !messageText.empty())
    {
        wxMessageBox("Could not convert the message to UTF-8.",
                     "Signing failed", wxOK | wxICON_ERROR, this);
        return;
    }
    std::string message;
    if (utf8.data())
        message.assign(utf8.data(), utf8.length());
    const std::string signature = signer.SignMessage(message);
    const std::string repeatedSignature = signer.SignMessage(message);
    if (signature.empty())
    {
        wxMessageBox("Could not sign the message. Generate or enter a private key first.",
                     "Signing failed", wxOK | wxICON_ERROR, this);
        return;
    }
    if (signature != repeatedSignature)
    {
        wxMessageBox("The signer returned different results for identical input. No signature was copied.",
                     "Non-deterministic signing error", wxOK | wxICON_ERROR, this);
        return;
    }

    const std::string serializedMessage = prepareSignMsg(message.c_str());
    BitcoinSHA256 messageHash;
    Bitcoin_DoubleSHA256(&messageHash, serializedMessage.data(),
                         serializedMessage.size());
    fprintf(stderr, "BTC_SIGN address=%s message_hex=", signingAddress.c_str());
    for (unsigned char byte : message)
        fprintf(stderr, "%02x", byte);
    fprintf(stderr, " hash=");
    for (unsigned char byte : messageHash.data)
        fprintf(stderr, "%02x", byte);
    fprintf(stderr, " signature=%s\n", signature.c_str());
    fflush(stderr);

    signatureOutputCtl->SetValue(signature);
    signAddressCtl->SetValue(wxString::FromUTF8(signingAddress));
    SetStatusText(wxString("Signed for ") + wxString::FromUTF8(signingAddress) +
                  wxString::Format(" (%lu UTF-8 bytes)",
                                   static_cast<unsigned long>(message.size())));
}

void Mainframe::OnVerifyMessage(wxCommandEvent& evt)
{
    (void)evt;
    const wxString messageText = signMessageCtl->GetValue();
    const wxScopedCharBuffer utf8 = messageText.utf8_str();
    if (!utf8.data() && !messageText.empty())
    {
        wxMessageBox("Could not convert the message to UTF-8.",
                     "Verification failed", wxOK | wxICON_ERROR, this);
        return;
    }
    std::string message;
    if (utf8.data()) message.assign(utf8.data(), utf8.length());
    const bool valid = VerifyBitcoinMessage(signAddressCtl->GetValue().ToStdString(),
                                             message, signatureOutputCtl->GetValue().ToStdString());
    SetStatusText(valid ? "Signature is valid for this address and message."
                        : "Signature is invalid for this address and message.");
    wxDialog resultDialog(this, wxID_ANY, "Message verification",
                          wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE);
    wxBitmap resultBitmap(36, 36, 24);
    wxMemoryDC iconDc;
    iconDc.SelectObject(resultBitmap);
    iconDc.SetBackground(wxBrush(resultDialog.GetBackgroundColour()));
    iconDc.Clear();
    const wxColour iconColour = valid ? wxColour(35, 145, 75) : wxColour(190, 55, 55);
    iconDc.SetPen(wxPen(iconColour, 3));
    iconDc.SetBrush(*wxTRANSPARENT_BRUSH);
    iconDc.DrawEllipse(3, 3, 30, 30);
    if (valid)
    {
        iconDc.DrawLine(10, 18, 15, 23);
        iconDc.DrawLine(15, 23, 25, 12);
    }
    else
    {
        iconDc.DrawLine(11, 11, 25, 25);
        iconDc.DrawLine(25, 11, 11, 25);
    }
    iconDc.SelectObject(wxNullBitmap);

    wxBoxSizer* dialogSizer = new wxBoxSizer(wxVERTICAL);
    wxBoxSizer* messageSizer = new wxBoxSizer(wxHORIZONTAL);
    messageSizer->Add(new wxStaticBitmap(&resultDialog, wxID_ANY, resultBitmap),
                      0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    messageSizer->Add(new wxStaticText(&resultDialog, wxID_ANY,
        valid ? "Signature is valid for this address and message."
              : "Signature is invalid for this address and message."),
        0, wxALIGN_CENTER_VERTICAL);
    dialogSizer->Add(messageSizer, 0, wxALL, 16);
    wxStdDialogButtonSizer* buttons = new wxStdDialogButtonSizer();
    buttons->AddButton(new wxButton(&resultDialog, wxID_OK));
    buttons->Realize();
    dialogSizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    resultDialog.SetSizerAndFit(dialogSizer);
    resultDialog.CentreOnParent();
    resultDialog.ShowModal();
}

void Mainframe::OnAddressFormat(wxCommandEvent& evt)
{
    (void)evt;
    const int format = signAddressFormat->GetSelection();
    const std::string address = format == 1 ? mybtc.getSegwitAddress() :
                                format == 2 ? mybtc.getBech32Address() :
                                              mybtc.getLagacyAddress();
    signAddressCtl->SetValue(wxString::FromUTF8(address));
}

void Mainframe::OnLoadWIF(wxCommandEvent& evt)
{
    (void)evt;
    const std::string wif = privkeyWIF->GetValue().ToStdString();
    if (!mybtc.setKeyPairWIF(wif))
    {
        wxMessageBox("The WIF private key is invalid or uses an unsupported network.",
                     "Could not load WIF", wxOK | wxICON_ERROR, this);
        return;
    }
    signatureOutputCtl->Clear();
    netchoice->SetSelection(mybtc.network == CNETWORK::mainnet ? 0 :
                            mybtc.network == CNETWORK::testnet ? 1 : 2);
    DisplayBitcoinData();
}

void Mainframe::OnAbout(wxCommandEvent& event)
{
    wxMessageBox("wxWidgets BTCAddress by Piyawut Piyapichart.", "About",
                 wxOK | wxICON_INFORMATION);
}

void Mainframe::OnGenButtonClicked(wxCommandEvent& evt)
{
    brainTextCtl->Remove(0, -1);
    mybtc.genRandomkey();
    signatureOutputCtl->Clear();
    DisplayBitcoinData();
}

void Mainframe::OnTextEdit(wxCommandEvent& evt)
{
    BitcoinSHA256 shavalue;
    Bitcoin_SHA256(&shavalue, evt.GetString(), strlen(evt.GetString().c_str()));
    mybtc.setKeyPair(shavalue.data, BITCOIN_SHA256_SIZE);
    signatureOutputCtl->Clear();
    DisplayBitcoinData();
}

void Mainframe::DisplayBitcoinData()
{
    wxString str_status;
    switch (netchoice->GetSelection())
    {
    case 0:
        mybtc.network = CNETWORK::mainnet;
        break;
    case 1:
        mybtc.network = CNETWORK::testnet;
        break;
    case 2:
        mybtc.network = CNETWORK::doge;
        break;
    }

    lagacyAddr->Remove(0, -1);
    segwitAddr->Remove(0, -1);
    bech32Addr->Remove(0, -1);
    privkeyBase58->Remove(0, -1);
    privkeyWIF->Remove(0, -1);
    lagacyAddr->WriteText(mybtc.getLagacyAddress());
    segwitAddr->WriteText(mybtc.getSegwitAddress());
    bech32Addr->WriteText(mybtc.getBech32Address());
    privkeyBase58->WriteText(mybtc.getPrivateKeyBase58Check());
    privkeyWIF->WriteText(mybtc.getPrivateKeyWIF_str());
    const int addressFormat = signAddressFormat->GetSelection();
    const std::string signingAddress = addressFormat == 1 ? mybtc.getSegwitAddress() :
                                      addressFormat == 2 ? mybtc.getBech32Address() :
                                                           mybtc.getLagacyAddress();
    signAddressCtl->SetValue(wxString::FromUTF8(signingAddress));
    str_status =
        wxString::Format("PrivateKey Hex is: %s", mybtc.getPrivateKeyHex());
    wxLogStatus(str_status);
}

void Mainframe::OnSaveAs(wxCommandEvent & WXUNUSED(event))
{
    wxFileDialog saveFileDialog(
        this,
        _("Save Text file"),
        "",
        "",
        "Text files (*.TXT)|*.txt",
        wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
    if (saveFileDialog.ShowModal() == wxID_CANCEL)
    {
        return;
    } // the user changed idea...

    // save the current contents in the file;
    // this can be done with e.g. wxWidgets output streams:
    wxFileOutputStream output_stream(saveFileDialog.GetPath());
    if (!output_stream.IsOk())
    {
        wxLogError("Cannot save current contents in file '%s'.",
                   saveFileDialog.GetPath());
        return;
    }

    // Save Data into file
    wxString dataaddress_str = "Lagacy address :";
    dataaddress_str.append(lagacyAddr->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("Segwit address :");
    dataaddress_str.append(segwitAddr->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("Bech32 address :");
    dataaddress_str.append(bech32Addr->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("Base58 Check Private key:");
    dataaddress_str.append(privkeyBase58->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("WIF Private key:");
    dataaddress_str.append(privkeyWIF->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("Private key HEX:");
    dataaddress_str.append(mybtc.getPrivateKeyHex());
    dataaddress_str.append("\n");
    output_stream.Write(dataaddress_str.c_str(), dataaddress_str.size());
    return;
}
