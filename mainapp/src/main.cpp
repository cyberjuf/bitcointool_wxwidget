#include "mainframe.h"
#include <wx/wx.h>
#include <wx/ipc.h>
#include <wx/snglinst.h>
#include <wx/filename.h>
#include <wx/stdpaths.h>

namespace
{
const wxString ActivationTopic = "BTCWXWIDGET_ACTIVATE";

wxString GetActivationServiceName()
{
#ifdef __WINDOWS__
  return "BTCwxwidget-" + wxGetUserId();
#else
  return wxFileName(wxStandardPaths::Get().GetUserLocalDataDir(),
                    "activate.sock").GetFullPath();
#endif
}

class ActivationConnection : public wxConnection
{
public:
  bool OnExec(const wxString& topic, const wxString& data) override
  {
    if (topic != ActivationTopic || data != "ACTIVATE")
      return false;
    wxTheApp->CallAfter([]()
    {
      wxTopLevelWindow* window = wxDynamicCast(wxTheApp->GetTopWindow(), wxTopLevelWindow);
      if (!window)
        return;
      if (window->IsIconized())
        window->Iconize(false);
      window->Show(true);
      window->Raise();
      window->SetFocus();
      window->RequestUserAttention(wxUSER_ATTENTION_INFO);
    });
    return true;
  }
};

class ActivationServer : public wxServer
{
public:
  wxConnectionBase* OnAcceptConnection(const wxString& topic) override
  {
    return topic == ActivationTopic ? new ActivationConnection() : nullptr;
  }
};
}

class MyApp : public wxApp
{
public:
  bool OnInit();

private:
  wxSingleInstanceChecker m_instanceChecker;
  ActivationServer m_activationServer;
};
wxIMPLEMENT_APP(MyApp);
bool MyApp::OnInit()
{
  // Wayland resolves the application icon from a desktop entry whose filename
  // matches this application ID.
  SetClassName("wxbtctools.run");
  const wxString instanceName = "BTCwxwidget-" + wxGetUserId();
  if (!m_instanceChecker.Create(instanceName))
  {
    wxMessageBox("Could not create the single-instance lock.", "BTC Address Tool",
                 wxOK | wxICON_ERROR);
    return false;
  }
  if (m_instanceChecker.IsAnotherRunning())
  {
    const wxString serviceName = GetActivationServiceName();
    wxClient client;
    wxConnectionBase* connection = nullptr;
    for (int attempt = 0; attempt < 10 && !connection; ++attempt)
    {
      connection = client.MakeConnection("localhost", serviceName, ActivationTopic);
      if (!connection)
        wxMilliSleep(100);
    }
    if (connection)
    {
      connection->Execute("ACTIVATE");
      delete connection;
    }
    return false;
  }

  const wxString userDataDir = wxStandardPaths::Get().GetUserLocalDataDir();
  if (!wxDirExists(userDataDir) &&
      !wxFileName::Mkdir(userDataDir, wxS_DIR_DEFAULT, wxPATH_MKDIR_FULL))
  {
    wxMessageBox("Could not create the application data directory.", "BTC Address Tool",
                 wxOK | wxICON_ERROR);
    return false;
  }
  const wxString serviceName = GetActivationServiceName();
  if (!m_activationServer.Create(serviceName))
  {
    wxMessageBox("Could not prepare the local single-instance activation service.",
                 "BTC Address Tool", wxOK | wxICON_ERROR);
    return false;
  }

  Mainframe *mainframe = new Mainframe("Bitcoin tools Application");
  mainframe->SetClientSize(800, 500);
  mainframe->Center();
  mainframe->Show();
  mainframe->Fit();
  return true;
}
