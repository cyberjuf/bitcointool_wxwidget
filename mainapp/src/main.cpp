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
  Mainframe *mainframe = new Mainframe("Bitcoin tools Application");
  mainframe->SetClientSize(800, 500);
  mainframe->Center();
  mainframe->Show();
  mainframe->Fit();
  return true;
}
