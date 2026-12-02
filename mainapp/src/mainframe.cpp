#include "../bitcoin.xpm"
#include "mainframe.h"
#include <wx/filedlg.h>
#include <wx/wfstream.h>
#include <wx/wx.h>
// #include "maindef.h"
enum
{
    Menu_Help_About = wxID_ABOUT,
    Menu_SaveAs = wxID_SAVEAS
};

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
    Bind(wxEVT_MENU, &Mainframe::OnAbout, this, Menu_Help_About);
    wxPanel* panel = new wxPanel(this);
    wxButton* genButton = new wxButton(panel, wxID_ANY, "Gen New Address",
                                       wxPoint(500, 240), wxSize(290, 50));
    wxButton* SaveButton = new wxButton(panel, wxID_ANY, "Save File",
                                        wxPoint(200, 240), wxSize(290, 50));

    genButton->Bind(wxEVT_BUTTON, &Mainframe::OnGenButtonClicked, this);
    SaveButton->Bind(wxEVT_BUTTON, &Mainframe::OnSaveAs, this);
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
                                wxSize(500, 35), wxTE_READONLY);

    new wxStaticText(panel, wxID_ANY, "Brain Wallet", wxPoint(10, 300), wxSize(150, 35));
    brainTextCtl =
        new wxTextCtrl(panel, wxID_ANY, "", wxPoint(160, 300), wxSize(500, 35));
    brainTextCtl->Bind(wxEVT_TEXT, &Mainframe::OnTextEdit, this);
    brainTextCtl->SetFocus();
    CreateStatusBar();
    // SetStatusText("Welcome to wxWidgets!");
    // wxLogMessage("Hello world from wxWidgets!");
    wxCommandEvent evt;
    OnGenButtonClicked(evt);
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
    DisplayBitcoinData();
}

void Mainframe::OnTextEdit(wxCommandEvent& evt)
{
    BitcoinSHA256 shavalue;
    Bitcoin_SHA256(&shavalue, evt.GetString(), strlen(evt.GetString().c_str()));
    mybtc.setKeyPair(shavalue.data, BITCOIN_SHA256_SIZE);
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
