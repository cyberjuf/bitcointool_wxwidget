#include "mainframe.h"
#include <wx/wx.h>
class MyApp : public wxApp
{
public:
  bool OnInit();
};
wxIMPLEMENT_APP(MyApp);
bool MyApp::OnInit()
{
  // Wayland resolves the application icon from a desktop entry whose filename
  // matches this application ID.
  SetClassName("wxbtctools.run");
  Mainframe *mainframe = new Mainframe("Bitcoin tools Application");
  mainframe->SetClientSize(800, 500);
  mainframe->Center();
  mainframe->Show();
  mainframe->Fit();
  return true;
}
