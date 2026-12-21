#ifndef MAINFRAME_H
#define MAINFRAME_H
#include "ecdsaobj.h"
#include <wx/wx.h>
#include <wx/notebook.h>

class Mainframe : public wxFrame
{
public:
  Mainframe(const wxString &title);

  wxDECLARE_EVENT_TABLE();

private:
  wxTextCtrl *lagacyAddr, *segwitAddr, *bech32Addr, *privkeyWIF, *privkeyBase58;
  wxChoice *netchoice;
  wxChoice *signAddressFormat;
  wxButton *checkValueButton = nullptr;
  wxTextCtrl *brainTextCtl, *signMessageCtl, *signatureOutputCtl, *signAddressCtl;
  BTCtools mybtc;
  void OnAbout(wxCommandEvent &event);
  void OnGenButtonClicked(wxCommandEvent &evt);
  void OnTextEdit(wxCommandEvent &evt);
  void OnSignMessage(wxCommandEvent &evt);
  void OnVerifyMessage(wxCommandEvent &evt);
  void OnAddressFormat(wxCommandEvent &evt);
  void OnLoadWIF(wxCommandEvent &evt);
  void OnCheckValue(wxCommandEvent &evt);
  void OnNetworkChoice(wxCommandEvent &evt);
  void OnShowQrCode(wxCommandEvent &evt);
  void DisplayBitcoinData();
  void OnSaveAs(wxCommandEvent &WXUNUSED(event));
};
#endif
