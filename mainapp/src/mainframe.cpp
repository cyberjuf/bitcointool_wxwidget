#include "../bitcoin.xpm"
#include "../bitcoin_app_icon.xpm"
#include "mainframe.h"
#include <wx/filedlg.h>
#include <wx/textdlg.h>
#include <wx/artprov.h>
#include <wx/sound.h>
#include <wx/filename.h>
#include <wx/stdpaths.h>
#include <wx/statbmp.h>
#include <wx/statline.h>
#include <wx/wfstream.h>
#include <wx/wx.h>
#include <cstdio>
#include <regex>
#include <curl/curl.h>
#include <qrencode.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <vector>
#include <cstring>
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
    Check_Value_Button,
    Network_Choice,
    Qr_Legacy_Button = wxID_HIGHEST + 30,
    Qr_Segwit_Button,
    Qr_Bech32_Button,
    Qr_Base58_Button,
    Qr_WIF_Button
};

wxBEGIN_EVENT_TABLE(Mainframe, wxFrame)
    EVT_MENU(Menu_Help_About, Mainframe::OnAbout)
    EVT_MENU(Gen_Button, Mainframe::OnGenButtonClicked)
    EVT_MENU(Save_Button, Mainframe::OnSaveAs)
    EVT_MENU(Check_Value_Button, Mainframe::OnCheckValue)
    EVT_BUTTON(Gen_Button, Mainframe::OnGenButtonClicked)
    EVT_BUTTON(Save_Button, Mainframe::OnSaveAs)
    EVT_BUTTON(Load_WIF_Button, Mainframe::OnLoadWIF)
    EVT_BUTTON(Sign_Message_Button, Mainframe::OnSignMessage)
    EVT_BUTTON(Verify_Message_Button, Mainframe::OnVerifyMessage)
    EVT_CHOICE(Sign_Address_Format, Mainframe::OnAddressFormat)
    EVT_TEXT(Brain_Wallet_Text, Mainframe::OnTextEdit)
    EVT_BUTTON(Check_Value_Button, Mainframe::OnCheckValue)
    EVT_CHOICE(Network_Choice, Mainframe::OnNetworkChoice)
    EVT_BUTTON(Qr_Legacy_Button, Mainframe::OnShowQrCode)
    EVT_BUTTON(Qr_Segwit_Button, Mainframe::OnShowQrCode)
    EVT_BUTTON(Qr_Bech32_Button, Mainframe::OnShowQrCode)
    EVT_BUTTON(Qr_Base58_Button, Mainframe::OnShowQrCode)
    EVT_BUTTON(Qr_WIF_Button, Mainframe::OnShowQrCode)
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

static wxBitmap MakeQrButtonBitmap()
{
    wxBitmap bitmap(24, 24, 24);
    wxMemoryDC dc(bitmap);
    dc.SetBackground(wxBrush(*wxWHITE));
    dc.Clear();
    dc.SetPen(*wxTRANSPARENT_PEN);
    dc.SetBrush(wxBrush(*wxBLACK));
    const int origins[3][2] = {{1, 1}, {15, 1}, {1, 15}};
    for (const auto& origin : origins)
    {
        dc.DrawRectangle(origin[0], origin[1], 8, 8);
        dc.SetBrush(wxBrush(*wxWHITE));
        dc.DrawRectangle(origin[0] + 2, origin[1] + 2, 4, 4);
        dc.SetBrush(wxBrush(*wxBLACK));
        dc.DrawRectangle(origin[0] + 3, origin[1] + 3, 2, 2);
    }
    const int modules[][2] = {{11, 10}, {14, 11}, {10, 14}, {12, 16},
                              {16, 13}, {18, 16}, {11, 19}, {15, 20}, {20, 20}};
    for (const auto& module : modules)
        dc.DrawRectangle(module[0], module[1], 2, 2);
    dc.SelectObject(wxNullBitmap);
    return bitmap;
}

static wxBitmap MakeKeyButtonBitmap()
{
    wxBitmap bitmap(28, 28, 24);
    wxMemoryDC dc(bitmap);
    dc.SetBackground(wxBrush(wxSystemSettings::GetColour(wxSYS_COLOUR_BTNFACE)));
    dc.Clear();
    dc.SetPen(wxPen(wxColour(55, 75, 110), 3));
    dc.SetBrush(*wxTRANSPARENT_BRUSH);
    dc.DrawCircle(8, 10, 6);
    dc.SetPen(wxPen(wxColour(55, 75, 110), 4));
    dc.DrawLine(12, 14, 23, 25);
    dc.DrawLine(18, 20, 15, 23);
    dc.DrawLine(21, 23, 18, 26);
    dc.SelectObject(wxNullBitmap);
    return bitmap;
}

static bool EncryptForOpenSsl(const std::string& plaintext,
                              const std::string& password,
                              std::string& encrypted)
{
    unsigned char salt[8];
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char derived[sizeof(key) + sizeof(iv)];
    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          salt, sizeof(salt), 100000, EVP_sha256(),
                          sizeof(derived), derived) != 1)
    {
        OPENSSL_cleanse(key, sizeof(key));
        OPENSSL_cleanse(iv, sizeof(iv));
        OPENSSL_cleanse(derived, sizeof(derived));
        return false;
    }
    std::memcpy(key, derived, sizeof(key));
    std::memcpy(iv, derived + sizeof(key), sizeof(iv));
    OPENSSL_cleanse(derived, sizeof(derived));

    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    if (!context)
    {
        OPENSSL_cleanse(key, sizeof(key));
        OPENSSL_cleanse(iv, sizeof(iv));
        return false;
    }
    std::vector<unsigned char> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int written = 0;
    int finalWritten = 0;
    const bool ok = EVP_EncryptInit_ex(context, EVP_aes_256_cbc(), nullptr, key, iv) == 1 &&
        EVP_EncryptUpdate(context, ciphertext.data(), &written,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) == 1 &&
        EVP_EncryptFinal_ex(context, ciphertext.data() + written, &finalWritten) == 1;
    EVP_CIPHER_CTX_free(context);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(iv, sizeof(iv));
    if (!ok)
    {
        OPENSSL_cleanse(ciphertext.data(), ciphertext.size());
        return false;
    }

    encrypted.assign("Salted__", 8);
    encrypted.append(reinterpret_cast<const char*>(salt), sizeof(salt));
    encrypted.append(reinterpret_cast<const char*>(ciphertext.data()), written + finalWritten);
    OPENSSL_cleanse(ciphertext.data(), ciphertext.size());
    return true;
}

static wxIcon MakeBitcoinIcon(int size)
{
    wxBitmap sourceBitmap(bitcoin_app_icon_xpm);
    wxImage image = sourceBitmap.ConvertToImage();
    if (image.IsOk())
        image.Rescale(size, size, wxIMAGE_QUALITY_HIGH);
    wxIcon icon;
    icon.CopyFromBitmap(wxBitmap(image));
    return icon;
}

Mainframe::Mainframe(const wxString& title)
: wxFrame(nullptr, wxID_ANY, title, wxDefaultPosition, wxDefaultSize,
          wxDEFAULT_FRAME_STYLE & ~wxRESIZE_BORDER)
{
    wxIconBundle appIcons;
    const int iconSizes[] = {16, 24, 32, 48, 64, 128};
    for (int size : iconSizes)
        appIcons.AddIcon(MakeBitcoinIcon(size));
    SetIcons(appIcons);
    SetIcon(MakeBitcoinIcon(32));

    wxMenu* helpMenu = new wxMenu;
    helpMenu->Append(Menu_Help_About, "&About\tF1", "About BTCAddress");

    wxMenu* actionsMenu = new wxMenu;
    actionsMenu->Append(Gen_Button, "Generate key\tCtrl+N", "Generate a new key and addresses");
    actionsMenu->Append(Save_Button, "Save file\tCtrl+S", "Save the displayed key and addresses");
    actionsMenu->Append(Check_Value_Button, "Check balance\tCtrl+B", "Check Bitcoin address balances");

    wxMenuBar* menuBar = new wxMenuBar(wxMB_DOCKABLE);
    menuBar->Append(actionsMenu, "&Actions");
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
    SetClientSize(860, 600);
    SetMinClientSize(wxSize(760, 540));

    wxBoxSizer* mainSizer = new wxBoxSizer(wxVERTICAL);
    wxStaticText* mainTitle = new wxStaticText(panel, wxID_ANY, "Bitcoin address wallet");
    wxFont titleFont = mainTitle->GetFont();
    titleFont.SetPointSize(titleFont.GetPointSize() + 4);
    titleFont.SetWeight(wxFONTWEIGHT_BOLD);
    mainTitle->SetFont(titleFont);
    mainSizer->Add(mainTitle, 0, wxLEFT | wxRIGHT | wxTOP, 18);
    mainSizer->Add(new wxStaticText(panel, wxID_ANY,
        "Generate addresses, import a WIF key, or check Bitcoin balances."),
        0, wxLEFT | wxRIGHT | wxBOTTOM, 18);

    wxStaticBoxSizer* addressBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Addresses");
    wxFlexGridSizer* addressGrid = new wxFlexGridSizer(3, 3, 10, 10);
    addressGrid->AddGrowableCol(1, 1);
    addressGrid->Add(new wxStaticText(panel, wxID_ANY, "Legacy (P2PKH)"), 0, wxALIGN_CENTER_VERTICAL);
    lagacyAddr = new wxTextCtrl(panel, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_READONLY);
    addressGrid->Add(lagacyAddr, 1, wxEXPAND);
    const wxBitmap qrButtonIcon = MakeQrButtonBitmap();
    wxButton* legacyQrButton = new wxButton(panel, Qr_Legacy_Button, "");
    legacyQrButton->SetBitmapLabel(qrButtonIcon);
    legacyQrButton->SetMinSize(wxSize(42, -1));
    legacyQrButton->SetToolTip("Show Legacy address QR code");
    addressGrid->Add(legacyQrButton, 0, wxALIGN_CENTER_VERTICAL);
    addressGrid->Add(new wxStaticText(panel, wxID_ANY, "SegWit (P2SH)"), 0, wxALIGN_CENTER_VERTICAL);
    segwitAddr = new wxTextCtrl(panel, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_READONLY);
    addressGrid->Add(segwitAddr, 1, wxEXPAND);
    wxButton* segwitQrButton = new wxButton(panel, Qr_Segwit_Button, "");
    segwitQrButton->SetBitmapLabel(qrButtonIcon);
    segwitQrButton->SetMinSize(wxSize(42, -1));
    segwitQrButton->SetToolTip("Show SegWit address QR code");
    addressGrid->Add(segwitQrButton, 0, wxALIGN_CENTER_VERTICAL);
    addressGrid->Add(new wxStaticText(panel, wxID_ANY, "Bech32 (P2WPKH)"), 0, wxALIGN_CENTER_VERTICAL);
    bech32Addr = new wxTextCtrl(panel, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_READONLY);
    addressGrid->Add(bech32Addr, 1, wxEXPAND);
    wxButton* bech32QrButton = new wxButton(panel, Qr_Bech32_Button, "");
    bech32QrButton->SetBitmapLabel(qrButtonIcon);
    bech32QrButton->SetMinSize(wxSize(42, -1));
    bech32QrButton->SetToolTip("Show Bech32 address QR code");
    addressGrid->Add(bech32QrButton, 0, wxALIGN_CENTER_VERTICAL);
    addressBox->Add(addressGrid, 1, wxEXPAND | wxALL, 12);
    mainSizer->Add(addressBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);

    wxStaticBoxSizer* keyBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Private key");
    wxFlexGridSizer* keyGrid = new wxFlexGridSizer(2, 4, 10, 10);
    keyGrid->AddGrowableCol(1, 1);
    keyGrid->Add(new wxStaticText(panel, wxID_ANY, "Base58"), 0, wxALIGN_CENTER_VERTICAL);
    privkeyBase58 = new wxTextCtrl(panel, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_READONLY);
    keyGrid->Add(privkeyBase58, 1, wxEXPAND);
    wxButton* base58QrButton = new wxButton(panel, Qr_Base58_Button, "");
    base58QrButton->SetBitmapLabel(qrButtonIcon);
    base58QrButton->SetMinSize(wxSize(42, -1));
    base58QrButton->SetToolTip("Show Base58 private key QR code");
    keyGrid->Add(base58QrButton, 0, wxALIGN_CENTER_VERTICAL);
    keyGrid->AddSpacer(1);
    keyGrid->Add(new wxStaticText(panel, wxID_ANY, "WIF"), 0, wxALIGN_CENTER_VERTICAL);
    privkeyWIF = new wxTextCtrl(panel, wxID_ANY, "");
    keyGrid->Add(privkeyWIF, 1, wxEXPAND);
    wxButton* importWifButton = new wxButton(panel, Load_WIF_Button, "Import WIF");
    keyGrid->Add(importWifButton, 0, wxEXPAND);
    wxButton* wifQrButton = new wxButton(panel, Qr_WIF_Button, "");
    wifQrButton->SetBitmapLabel(qrButtonIcon);
    wifQrButton->SetMinSize(wxSize(42, -1));
    wifQrButton->SetToolTip("Show WIF private key QR code");
    keyGrid->Add(wifQrButton, 0, wxALIGN_CENTER_VERTICAL);
    keyBox->Add(keyGrid, 1, wxEXPAND | wxALL, 12);
    mainSizer->Add(keyBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);

    wxStaticBoxSizer* brainBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Brain wallet");
    brainTextCtl = new wxTextCtrl(panel, Brain_Wallet_Text, "");
    brainTextCtl->SetHint("Enter text to derive a private key");
    brainBox->Add(brainTextCtl, 0, wxEXPAND | wxALL, 12);
    mainSizer->Add(brainBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);

    wxBoxSizer* actions = new wxBoxSizer(wxHORIZONTAL);
    wxArrayString choices;
    choices.Add("Bitcoin mainnet");
    choices.Add("Bitcoin testnet");
    choices.Add("Dogecoin");
    netchoice = new wxChoice(panel, Network_Choice, wxDefaultPosition, wxSize(170, -1), choices);
    netchoice->Select(0);
    actions->Add(netchoice, 0, wxRIGHT, 10);
    wxButton* saveButton = new wxButton(panel, Save_Button, "Save file (Ctrl+S)");
    saveButton->SetToolTip("Save the displayed key and addresses (Ctrl+S)");
    actions->Add(saveButton, 0, wxRIGHT, 10);
    checkValueButton = new wxButton(panel, Check_Value_Button, "Check balance (Ctrl+B)");
    checkValueButton->SetToolTip("Check Bitcoin address balances (Ctrl+B)");
    checkValueButton->Enable(netchoice->GetSelection() == 0);
    actions->Add(checkValueButton, 0);
    actions->AddStretchSpacer(1);

    wxButton* generateButton = new wxButton(panel, Gen_Button, "Generate key");
    generateButton->SetBitmapLabel(MakeKeyButtonBitmap());
    generateButton->SetBitmapMargins(8, 6);
    generateButton->SetMinSize(wxSize(205, 48));
    wxFont generateFont = generateButton->GetFont();
    generateFont.SetPointSize(generateFont.GetPointSize() + 1);
    generateFont.SetWeight(wxFONTWEIGHT_BOLD);
    generateButton->SetFont(generateFont);
    generateButton->SetToolTip("Generate a new private key and addresses (Ctrl+N)");
    actions->Add(generateButton, 0);
    mainSizer->Add(actions, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);
    panel->SetSizer(mainSizer);

    wxBoxSizer* signSizer = new wxBoxSizer(wxVERTICAL);
    wxStaticText* signTitle = new wxStaticText(signPanel, wxID_ANY, "Sign or verify a message");
    wxFont signTitleFont = signTitle->GetFont();
    signTitleFont.SetPointSize(signTitleFont.GetPointSize() + 3);
    signTitleFont.SetWeight(wxFONTWEIGHT_BOLD);
    signTitle->SetFont(signTitleFont);
    signSizer->Add(signTitle, 0, wxLEFT | wxRIGHT | wxTOP, 18);
    signSizer->Add(new wxStaticText(signPanel, wxID_ANY,
        "Sign a message with the loaded WIF key, or verify an existing signature."),
        0, wxLEFT | wxRIGHT | wxBOTTOM, 18);

    wxStaticBoxSizer* messageBox = new wxStaticBoxSizer(wxVERTICAL, signPanel, "Message");
    signMessageCtl = new wxTextCtrl(signPanel, wxID_ANY, "", wxDefaultPosition,
                                    wxSize(-1, 110), wxTE_MULTILINE);
    messageBox->Add(signMessageCtl, 1, wxEXPAND | wxALL, 12);
    wxButton* signButton = new wxButton(signPanel, Sign_Message_Button, "Sign message");
    signButton->SetBitmapLabel(wxArtProvider::GetBitmap(wxART_EDIT, wxART_BUTTON, wxSize(16, 16)));
    messageBox->Add(signButton, 0, wxALIGN_RIGHT | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    signSizer->Add(messageBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);

    wxStaticBoxSizer* signatureBox = new wxStaticBoxSizer(wxVERTICAL, signPanel, "Signature");
    wxFlexGridSizer* signGrid = new wxFlexGridSizer(3, 2, 10, 12);
    signGrid->AddGrowableCol(1, 1);
    signGrid->Add(new wxStaticText(signPanel, wxID_ANY, "Address type"), 0, wxALIGN_CENTER_VERTICAL);
    wxArrayString addressFormats;
    addressFormats.Add("Legacy (P2PKH)");
    addressFormats.Add("SegWit (P2SH)");
    addressFormats.Add("Bech32 (P2WPKH)");
    signAddressFormat = new wxChoice(signPanel, Sign_Address_Format,
                                     wxDefaultPosition, wxSize(220, -1), addressFormats);
    signAddressFormat->SetSelection(0);
    signGrid->Add(signAddressFormat, 0, wxEXPAND);
    signGrid->Add(new wxStaticText(signPanel, wxID_ANY, "Signing address"), 0, wxALIGN_CENTER_VERTICAL);
    signAddressCtl = new wxTextCtrl(signPanel, wxID_ANY, "");
    signGrid->Add(signAddressCtl, 1, wxEXPAND);
    signGrid->Add(new wxStaticText(signPanel, wxID_ANY, "Base64 signature"), 0, wxALIGN_TOP);
    signatureOutputCtl = new wxTextCtrl(signPanel, wxID_ANY, "", wxDefaultPosition,
                                        wxSize(-1, 75), wxTE_MULTILINE);
    signGrid->Add(signatureOutputCtl, 1, wxEXPAND);
    signatureBox->Add(signGrid, 1, wxEXPAND | wxALL, 12);
    wxButton* verifyButton = new wxButton(signPanel, Verify_Message_Button, "Verify signature");
    verifyButton->SetBitmapLabel(wxArtProvider::GetBitmap(wxART_TICK_MARK, wxART_BUTTON, wxSize(16, 16)));
    signatureBox->Add(verifyButton, 0, wxALIGN_RIGHT | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    signSizer->Add(signatureBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 16);
    signSizer->Add(new wxStaticText(signPanel, wxID_ANY,
        "Bitcoin message signatures use a legacy P2PKH address."),
        0, wxLEFT | wxRIGHT | wxBOTTOM, 16);
    signPanel->SetSizer(signSizer);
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

void Mainframe::OnNetworkChoice(wxCommandEvent& evt)
{
    (void)evt;
    checkValueButton->Enable(netchoice->GetSelection() == 0);
}

void Mainframe::OnShowQrCode(wxCommandEvent& evt)
{
    wxString title;
    wxString value;
    bool isPrivateKey = false;
    switch (evt.GetId())
    {
    case Qr_Legacy_Button: title = "Legacy address"; value = lagacyAddr->GetValue(); break;
    case Qr_Segwit_Button: title = "SegWit address"; value = segwitAddr->GetValue(); break;
    case Qr_Bech32_Button: title = "Bech32 address"; value = bech32Addr->GetValue(); break;
    case Qr_Base58_Button: title = "Base58 private key"; value = privkeyBase58->GetValue(); isPrivateKey = true; break;
    case Qr_WIF_Button: title = "WIF private key"; value = privkeyWIF->GetValue(); isPrivateKey = true; break;
    default: return;
    }
    if (value.empty())
    {
        wxMessageBox("There is no value to encode yet.", "QR code",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }

    const wxScopedCharBuffer utf8 = value.utf8_str();
    QRcode* qr = QRcode_encodeString8bit(utf8.data(), 0, QR_ECLEVEL_H);
    if (!qr)
    {
        wxMessageBox("Could not create a QR code for this value.", "QR code",
                     wxOK | wxICON_ERROR, this);
        return;
    }

    const int imageSize = 320;
    const int quietZone = 4;
    const int cellSize = imageSize / (qr->width + quietZone * 2);
    const int drawnSize = cellSize * (qr->width + quietZone * 2);
    const int offset = (imageSize - drawnSize) / 2 + cellSize * quietZone;
    wxBitmap qrBitmap(imageSize, imageSize, 24);
    wxMemoryDC dc(qrBitmap);
    dc.SetBackground(wxBrush(*wxWHITE));
    dc.Clear();
    dc.SetPen(*wxTRANSPARENT_PEN);
    dc.SetBrush(wxBrush(*wxBLACK));
    for (int y = 0; y < qr->width; ++y)
        for (int x = 0; x < qr->width; ++x)
            if (qr->data[y * qr->width + x] & 0x1)
                dc.DrawRectangle(offset + x * cellSize, offset + y * cellSize,
                                 cellSize, cellSize);
    dc.SelectObject(wxNullBitmap);
    QRcode_free(qr);

    wxDialog qrDialog(this, wxID_ANY, title + " QR code",
                      wxDefaultPosition, wxSize(420, 510),
                      wxDEFAULT_DIALOG_STYLE & ~wxRESIZE_BORDER);
    wxBoxSizer* dialogSizer = new wxBoxSizer(wxVERTICAL);
    dialogSizer->Add(new wxStaticText(&qrDialog, wxID_ANY, title),
                     0, wxALIGN_CENTER_HORIZONTAL | wxTOP, 14);
    dialogSizer->Add(new wxStaticBitmap(&qrDialog, wxID_ANY, qrBitmap),
                     0, wxALIGN_CENTER_HORIZONTAL | wxALL, 12);
    wxTextCtrl* valueCtrl = new wxTextCtrl(&qrDialog, wxID_ANY, value,
        wxDefaultPosition, wxDefaultSize, wxTE_READONLY | wxBORDER_SIMPLE);
    dialogSizer->Add(valueCtrl, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 14);
    if (isPrivateKey)
    {
        wxStaticText* warning = new wxStaticText(&qrDialog, wxID_ANY,
            "This QR code contains private key data. Anyone who scans it may access the funds.");
        warning->Wrap(380);
        warning->SetForegroundColour(wxColour(170, 45, 35));
        dialogSizer->Add(warning, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 14);
    }
    wxStdDialogButtonSizer* buttons = new wxStdDialogButtonSizer();
    buttons->AddButton(new wxButton(&qrDialog, wxID_OK, "Close"));
    buttons->Realize();
    dialogSizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    qrDialog.SetSizer(dialogSizer);
    qrDialog.SetSizeHints(420, 510, 420, 510);
    qrDialog.CentreOnParent();
    qrDialog.ShowModal();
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

    long long total = 0;
    bool anyFailed = false;
    bool hasNonZeroBalance = false;
    for (int i = 0; i < 3; ++i)
    {
        if (failed[i])
        {
            anyFailed = true;
        }
        else
        {
            total += balances[i];
            if (balances[i] != 0)
                hasNonZeroBalance = true;
        }
    }
    checkValueButton->Enable();
    SetStatusText("Address balance check complete.");
    if (hasNonZeroBalance)
        PlayAlert();
    else
        PlayDing();

    wxDialog resultDialog(this, wxID_ANY, "Bitcoin address balances",
                          wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE);
    wxBoxSizer* dialogSizer = new wxBoxSizer(wxVERTICAL);
    wxStaticText* dialogTitle = new wxStaticText(&resultDialog, wxID_ANY,
        "Balances for the three generated Bitcoin addresses");
    wxFont dialogTitleFont = dialogTitle->GetFont();
    dialogTitleFont.SetPointSize(dialogTitleFont.GetPointSize() + 2);
    dialogTitleFont.SetWeight(wxFONTWEIGHT_BOLD);
    dialogTitle->SetFont(dialogTitleFont);
    dialogSizer->Add(dialogTitle, 0, wxLEFT | wxRIGHT | wxTOP, 16);
    wxStaticText* subtitle = new wxStaticText(&resultDialog, wxID_ANY,
        "Address values are shown in BTC. Click an address to select and copy it.");
    dialogSizer->Add(subtitle, 0, wxLEFT | wxRIGHT | wxTOP, 16);

    for (int i = 0; i < 3; ++i)
    {
        wxStaticBoxSizer* addressSizer = new wxStaticBoxSizer(wxVERTICAL, &resultDialog, labels[i]);
        wxTextCtrl* addressCtrl = new wxTextCtrl(&resultDialog, wxID_ANY,
            wxString::FromUTF8(addresses[i]), wxDefaultPosition, wxDefaultSize,
            wxTE_READONLY | wxBORDER_SIMPLE);
        addressSizer->Add(addressCtrl, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 10);
        wxString balanceText = failed[i] ? "Balance unavailable" :
            wxString::Format("%.8f BTC", balances[i] / 100000000.0);
        wxStaticText* balanceLabel = new wxStaticText(&resultDialog, wxID_ANY, balanceText);
        wxFont balanceFont = balanceLabel->GetFont();
        balanceFont.SetPointSize(balanceFont.GetPointSize() + 1);
        balanceFont.SetWeight(wxFONTWEIGHT_BOLD);
        balanceLabel->SetFont(balanceFont);
        addressSizer->Add(balanceLabel, 0, wxLEFT | wxRIGHT | wxBOTTOM | wxTOP, 10);
        dialogSizer->Add(addressSizer, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    }

    wxStaticBoxSizer* totalSizer = new wxStaticBoxSizer(wxVERTICAL, &resultDialog,
        anyFailed ? "Partial total" : "Combined total");
    wxStaticText* totalLabel = new wxStaticText(&resultDialog,
        wxID_ANY, wxString::Format("%.8f BTC", total / 100000000.0));
    wxFont totalFont = totalLabel->GetFont();
    totalFont.SetPointSize(totalFont.GetPointSize() + 3);
    totalFont.SetWeight(wxFONTWEIGHT_BOLD);
    totalLabel->SetFont(totalFont);
    totalSizer->Add(totalLabel, 0, wxALL, 10);
    dialogSizer->Add(totalSizer, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    if (anyFailed)
        dialogSizer->Add(new wxStaticText(&resultDialog, wxID_ANY,
            "Some addresses could not be checked. The total includes successful lookups only."),
            0, wxLEFT | wxRIGHT | wxTOP, 16);

    wxStdDialogButtonSizer* buttons = new wxStdDialogButtonSizer();
    buttons->AddButton(new wxButton(&resultDialog, wxID_OK, "Close"));
    buttons->Realize();
    dialogSizer->Add(buttons, 0, wxEXPAND | wxALL, 12);
    resultDialog.SetSizerAndFit(dialogSizer);
    resultDialog.SetMinSize(wxSize(640, -1));
    resultDialog.CentreOnParent();
    resultDialog.ShowModal();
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
    (void)event;
    const wxString licenseText =
        "MIT License\n\n"
        "Copyright 2026 Piyawut Piyapichart\n\n"
        "Permission is hereby granted, free of charge, to any person obtaining a copy "
        "of this software and associated documentation files (the Software), to deal "
        "in the Software without restriction, including without limitation the rights "
        "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell "
        "copies of the Software, and to permit persons to whom the Software is "
        "furnished to do so, subject to the following conditions:\n\n"
        "The above copyright notice and this permission notice shall be included in "
        "all copies or substantial portions of the Software.\n\n"
        "THE SOFTWARE IS PROVIDED AS IS, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR "
        "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, "
        "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL "
        "THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER "
        "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING "
        "FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS "
        "IN THE SOFTWARE.";

    wxDialog aboutDialog(this, wxID_ANY, "About BTC Address Tool",
                         wxDefaultPosition, wxSize(600, 460),
                         wxDEFAULT_DIALOG_STYLE & ~wxRESIZE_BORDER);
    wxBoxSizer* dialogSizer = new wxBoxSizer(wxVERTICAL);
    wxNotebook* tabs = new wxNotebook(&aboutDialog, wxID_ANY);
    wxPanel* aboutPage = new wxPanel(tabs);
    wxPanel* licensePage = new wxPanel(tabs);

    wxBoxSizer* aboutSizer = new wxBoxSizer(wxVERTICAL);
    wxBoxSizer* identitySizer = new wxBoxSizer(wxHORIZONTAL);
    wxImage logoImage = wxBitmap(bitcoin_xpm).ConvertToImage();
    if (logoImage.IsOk())
    {
        logoImage.Rescale(56, 56, wxIMAGE_QUALITY_HIGH);
        identitySizer->Add(new wxStaticBitmap(aboutPage, wxID_ANY, wxBitmap(logoImage)),
                           0, wxRIGHT | wxALIGN_TOP, 16);
    }
    wxBoxSizer* nameSizer = new wxBoxSizer(wxVERTICAL);
    wxStaticText* appName = new wxStaticText(aboutPage, wxID_ANY, "BTC Address Tool");
    wxFont appNameFont = appName->GetFont();
    appNameFont.SetPointSize(appNameFont.GetPointSize() + 4);
    appNameFont.SetWeight(wxFONTWEIGHT_BOLD);
    appName->SetFont(appNameFont);
    nameSizer->Add(appName, 0, wxBOTTOM, 4);
    nameSizer->Add(new wxStaticText(aboutPage, wxID_ANY, "Version 1.0"), 0);
    nameSizer->Add(new wxStaticText(aboutPage, wxID_ANY,
        "Copyright 2026 Piyawut Piyapichart"), 0, wxTOP, 4);
    identitySizer->Add(nameSizer, 1, wxEXPAND);
    aboutSizer->Add(identitySizer, 0, wxEXPAND | wxALL, 20);
    wxStaticLine* divider = new wxStaticLine(aboutPage);
    aboutSizer->Add(divider, 0, wxEXPAND | wxLEFT | wxRIGHT, 20);
    wxStaticText* description = new wxStaticText(aboutPage, wxID_ANY,
        "Generate Legacy, SegWit, and Bech32 addresses, import WIF keys, "
        "check Bitcoin mainnet balances, and sign or verify messages.");
    description->Wrap(520);
    aboutSizer->Add(description, 0, wxEXPAND | wxALL, 20);
    aboutPage->SetSizer(aboutSizer);

    wxBoxSizer* licenseSizer = new wxBoxSizer(wxVERTICAL);
    wxTextCtrl* licenseControl = new wxTextCtrl(licensePage, wxID_ANY, licenseText,
        wxDefaultPosition, wxDefaultSize,
        wxTE_MULTILINE | wxTE_READONLY | wxTE_WORDWRAP);
    licenseSizer->Add(licenseControl, 1, wxEXPAND | wxALL, 12);
    licensePage->SetSizer(licenseSizer);
    tabs->AddPage(aboutPage, "About", true);
    tabs->AddPage(licensePage, "MIT License", false);
    dialogSizer->Add(tabs, 1, wxEXPAND | wxALL, 12);
    wxStdDialogButtonSizer* buttons = new wxStdDialogButtonSizer();
    buttons->AddButton(new wxButton(&aboutDialog, wxID_OK, "Close"));
    buttons->Realize();
    dialogSizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    aboutDialog.SetSizer(dialogSizer);
    aboutDialog.SetSizeHints(600, 460, 600, 460);
    aboutDialog.CentreOnParent();
    aboutDialog.ShowModal();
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
    if (checkValueButton)
        checkValueButton->Enable(mybtc.network == CNETWORK::mainnet);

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
    wxDialog saveOptions(this, wxID_ANY, "Save options",
                         wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE);
    wxBoxSizer* optionsSizer = new wxBoxSizer(wxVERTICAL);
    optionsSizer->Add(new wxStaticText(&saveOptions, wxID_ANY,
        "Choose how to save the address and private key data."),
        0, wxLEFT | wxRIGHT | wxTOP, 16);
    wxArrayString saveModes;
    saveModes.Add("Encrypt with password (recommended)");
    saveModes.Add("Save without encryption");
    wxRadioBox* saveMode = new wxRadioBox(&saveOptions, wxID_ANY, "File protection",
        wxDefaultPosition, wxDefaultSize, saveModes, 1, wxRA_SPECIFY_ROWS);
    saveMode->SetSelection(0);
    optionsSizer->Add(saveMode, 0, wxEXPAND | wxALL, 16);
    wxStdDialogButtonSizer* optionButtons = new wxStdDialogButtonSizer();
    optionButtons->AddButton(new wxButton(&saveOptions, wxID_OK, "Continue"));
    optionButtons->AddButton(new wxButton(&saveOptions, wxID_CANCEL));
    optionButtons->Realize();
    optionsSizer->Add(optionButtons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    saveOptions.SetSizerAndFit(optionsSizer);
    saveOptions.CentreOnParent();
    if (saveOptions.ShowModal() != wxID_OK)
        return;
    const bool encryptFile = saveMode->GetSelection() == 0;

    wxString password;
    if (encryptFile)
    {
        {
            wxPasswordEntryDialog passwordDialog(
                this, "Enter a password to encrypt the saved file.", "Encrypt saved file");
            if (passwordDialog.ShowModal() != wxID_OK)
                return;
            password = passwordDialog.GetValue();
        }
        if (password.empty())
        {
            wxMessageBox("The password cannot be empty.", "Save cancelled",
                         wxOK | wxICON_WARNING, this);
            return;
        }
        {
            wxPasswordEntryDialog confirmDialog(
                this, "Enter the password again to confirm.", "Confirm encryption password");
            if (confirmDialog.ShowModal() != wxID_OK)
                return;
            if (confirmDialog.GetValue() != password)
            {
                wxMessageBox("The passwords do not match. Nothing was saved.",
                             "Save cancelled", wxOK | wxICON_WARNING, this);
                return;
            }
        }
    }

    wxFileDialog saveFileDialog(
        this,
        encryptFile ? _("Save encrypted file") : _("Save unencrypted file"),
        "",
        "",
        encryptFile ? "Encrypted files (*.enc)|*.enc|All files (*.*)|*.*"
                    : "Text files (*.txt)|*.txt|All files (*.*)|*.*",
        wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
    if (saveFileDialog.ShowModal() == wxID_CANCEL)
        return;

    wxString dataaddress_str = "Legacy address :";
    dataaddress_str.append(lagacyAddr->GetValue());
    dataaddress_str.append("\n");
    dataaddress_str.append("SegWit address :");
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
    const wxScopedCharBuffer plaintextUtf8 = dataaddress_str.utf8_str();
    if (!plaintextUtf8.data())
    {
        wxMessageBox("Could not convert the save data to UTF-8.", "Save failed",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    const std::string plaintext(plaintextUtf8.data(), plaintextUtf8.length());
    std::string outputData;
    if (encryptFile)
    {
        const wxScopedCharBuffer passwordUtf8 = password.utf8_str();
        if (!passwordUtf8.data())
        {
            wxMessageBox("Could not convert the password to UTF-8.", "Save failed",
                         wxOK | wxICON_ERROR, this);
            return;
        }
        std::string passwordBytes(passwordUtf8.data(), passwordUtf8.length());
        const bool encryptionOk = EncryptForOpenSsl(plaintext, passwordBytes, outputData);
        OPENSSL_cleanse(&passwordBytes[0], passwordBytes.size());
        if (!encryptionOk)
        {
            wxMessageBox("Could not encrypt the save data.", "Save failed",
                         wxOK | wxICON_ERROR, this);
            return;
        }
    }
    else
    {
        outputData = plaintext;
    }

    wxFileOutputStream outputStream(saveFileDialog.GetPath());
    if (!outputStream.IsOk())
    {
        wxMessageBox("Could not open the selected file for writing.", "Save failed",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    outputStream.Write(outputData.data(), outputData.size());
    if (!outputStream.IsOk() || outputStream.LastWrite() != outputData.size())
    {
        wxMessageBox("Could not write the file completely.", "Save failed",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    SetStatusText(encryptFile ? "Encrypted file saved." : "Unencrypted file saved.");
}
